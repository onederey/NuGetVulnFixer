using NuGet.Versioning;

namespace NuGetVulnFixer;

public enum FixStatus
{
    Fixed,
    DryRunPlanned,
    NoCompatibleFix,
    Failed,
    Skipped
}

public enum FixStrategy
{
    None,
    DirectUpdate,
    ParentUpdate,
    CpmPin,
    CsprojPin
}

public sealed record PackageFixResult(
    string PackageId,
    NuGetVersion FromVersion,
    NuGetVersion? ToVersion,
    bool IsDirect,
    FixStatus Status,
    FixStrategy Strategy,
    IReadOnlyList<VulnerabilityAdvisory> Advisories,
    IReadOnlyList<string> AffectedProjects,
    IReadOnlyList<string> ModifiedFiles,
    string? FallbackReason,
    string? Attempt1FailureReason,
    string? Attempt2FailureReason,
    string? SkipReason);

public sealed record OrchestrationSummary(
    string SlnPath,
    DateTimeOffset Timestamp,
    bool IsDryRun,
    IReadOnlyList<PackageFixResult> Results);

public sealed class FixOrchestrator(
    IDotnetRunner runner,
    VulnerabilityScanner scanner,
    NuGetVersionResolver resolver,
    DependencyGraph dependencyGraph,
    XmlProjectPatcher xmlPatcher,
    IOutdatedPackageResolver? outdatedResolver = null,
    IPackageSearchResolver? packageSearchResolver = null,
    IAppLogger? logger = null)
{
    private readonly IOutdatedPackageResolver _outdatedResolver = outdatedResolver ?? new DotnetOutdatedPackageResolver(runner);
    private readonly IPackageSearchResolver _packageSearchResolver = packageSearchResolver ?? new DotnetPackageSearchResolver(runner);
    private readonly IAppLogger? _logger = logger;

    public async Task<OrchestrationSummary> RunAsync(CliOptions options, CancellationToken cancellationToken = default)
    {
        var logger = _logger ?? new ConsoleAppLogger(options.Verbose);
        var originalSlnPath = options.SlnPath;
        var workingDir = Path.GetDirectoryName(originalSlnPath)!;

        logger.Debug("Init", $"Starting orchestration for '{originalSlnPath}' (dryRun: {options.DryRun}, skipTests: {options.SkipTests}, allowMajor: {options.AllowMajor})...");

        // Automatically sanitize .shproj from .sln in-memory/temp to prevent MSBuild CodeSharing errors
        using var sanitizer = SolutionSanitizer.Create(originalSlnPath);
        var effectiveSlnPath = sanitizer.EffectiveSlnPath;
        if (!string.Equals(effectiveSlnPath, originalSlnPath, StringComparison.OrdinalIgnoreCase))
        {
            logger.Debug("Preflight", $"Sanitized solution created to bypass incompatible project types: '{effectiveSlnPath}'.");
        }

        // Skip entire solution if --skip-test-solutions is set and solution has test projects
        if (options.SkipTestSolutions && File.Exists(effectiveSlnPath))
        {
            logger.Debug("Preflight", "Checking if solution contains test projects (--skip-test-solutions)...");
            var slnText = await File.ReadAllTextAsync(effectiveSlnPath, cancellationToken);
            var projPaths = SolutionProjectExtractor.GetProjectPaths(slnText, workingDir);
            if (projPaths.Any(p => TestProjectDetector.IsTestProject(p, workingDir)))
            {
                logger.Debug("Preflight", "Solution contains test projects and --skip-test-solutions was specified. Skipping solution.");
                return new OrchestrationSummary(originalSlnPath, DateTimeOffset.Now, options.DryRun, Array.Empty<PackageFixResult>());
            }
        }

        var workaroundState = new BuildWorkaroundState();

        // Preflight Check: clean (best-effort; may fail before initial restore)
        var configurationArg = FormatConfigurationArg(options.Configuration);
        var initialMsbuildArgs = FormatMsBuildWorkaroundArgs(workaroundState.DisableStaticWebAssets);
        logger.Debug("Preflight", $"Starting baseline preflight checks (clean, restore, build, test; configuration: {options.Configuration})...");
        logger.Debug("Preflight", $"Running baseline 'dotnet clean{initialMsbuildArgs}{configurationArg}' on '{effectiveSlnPath}'...");
        var cleanPreflight = await runner.RunAsync(workingDir, $"clean \"{effectiveSlnPath}\"{initialMsbuildArgs}{configurationArg}", cancellationToken);
        if (cleanPreflight.Success)
        {
            logger.Debug("Preflight", "Baseline 'dotnet clean' succeeded.");
        }
        else
        {
            logger.Debug("Preflight", $"Baseline 'dotnet clean' failed (continuing with restore and non-incremental build): {FormatError(cleanPreflight)}");
            if (IsStaticWebAssetsHotReloadError(cleanPreflight))
            {
                workaroundState.DisableStaticWebAssets = true;
                logger.Debug("Preflight", "Detected StaticWebAssets HotReload/JSModules endpoint error during clean; enabling -p:StaticWebAssetsEnabled=false for build and test.");
            }
        }

        // Preflight Check: restore
        var configArg = !string.IsNullOrWhiteSpace(options.ConfigFile) ? $" --configfile \"{options.ConfigFile}\"" : "";
        logger.Debug("Preflight", $"Running baseline 'dotnet restore' on '{effectiveSlnPath}'...");
        var restorePreflight = await runner.RunAsync(workingDir, $"restore \"{effectiveSlnPath}\"{configArg}", cancellationToken);
        if (!restorePreflight.Success)
        {
            logger.Debug("Preflight", "Baseline 'dotnet restore' failed.");
            throw new InvalidOperationException($"Initial 'dotnet restore' failed before any changes:{Environment.NewLine}{FormatError(restorePreflight)}");
        }
        logger.Debug("Preflight", "Baseline 'dotnet restore' succeeded.");

        // Preflight Check: build
        bool noIncrementalPreflight = !cleanPreflight.Success;
        var buildPreflight = await RunBuildWithStaticWebAssetsFallbackAsync(
            workingDir,
            effectiveSlnPath,
            noIncrementalPreflight,
            configurationArg,
            workaroundState,
            stage: "Preflight",
            contextLabel: "baseline",
            logger,
            cancellationToken);
        if (!buildPreflight.Success)
        {
            logger.Debug("Preflight", "Baseline 'dotnet build' failed.");
            var usedSubcommand = noIncrementalPreflight ? "build --no-restore --no-incremental" : "build --no-restore";
            throw new InvalidOperationException($"Initial 'dotnet {usedSubcommand}' failed before any changes:{Environment.NewLine}{FormatError(buildPreflight)}");
        }
        logger.Debug("Preflight", "Baseline 'dotnet build' succeeded.");

        // Preflight Check: tests (ensure baseline is green before modifying dependencies)
        if (!options.SkipTests && !options.DryRun)
        {
            var (testSuccess, testPreflight, rebuildFailure) = await RunTestWithStaticWebAssetsFallbackAsync(
                workingDir,
                effectiveSlnPath,
                configurationArg,
                workaroundState,
                stage: "Preflight",
                contextLabel: "baseline",
                logger,
                cancellationToken);
            if (!testSuccess)
            {
                if (rebuildFailure != null)
                {
                    logger.Debug("Preflight", "Baseline 'dotnet build' fallback during test failed.");
                    throw new InvalidOperationException($"Initial 'dotnet build' failed before any changes:{Environment.NewLine}{FormatError(rebuildFailure)}");
                }

                logger.Debug("Preflight", "Baseline 'dotnet test' failed.");
                throw new InvalidOperationException($"Initial 'dotnet test' failed before any changes. Please fix existing test failures first or run with --skip-tests:{Environment.NewLine}{FormatError(testPreflight)}");
            }
            logger.Debug("Preflight", "Baseline 'dotnet test' succeeded.");
        }
        else
        {
            logger.Debug("Preflight", "Skipping baseline 'dotnet test' (--skip-tests or --dry-run is set).");
        }
        logger.Debug("Preflight", "All baseline preflight checks passed successfully.");

        logger.Debug("Scan", $"Scanning solution for vulnerable packages...");
        var vulnerableGroups = await scanner.ScanAsync(effectiveSlnPath, options.ConfigFile, cancellationToken);
        if (vulnerableGroups.Count == 0)
        {
            logger.Debug("Scan", "No vulnerable packages found in solution.");
            return new OrchestrationSummary(originalSlnPath, DateTimeOffset.Now, options.DryRun, Array.Empty<PackageFixResult>());
        }

        logger.Debug("Scan", $"Scan identified {vulnerableGroups.Count} vulnerable package group(s):");
        foreach (var g in vulnerableGroups)
        {
            var severities = string.Join(", ", g.AllAdvisories.Select(a => a.Severity).Distinct());
            logger.Debug("Scan", $"  - {g.PackageId} (Current: {g.MaxCurrentVersion}, Direct: {g.HasDirect}, Occurrences: {g.Occurrences.Count}, Severities: [{severities}])");
        }

        // Process Direct dependencies first so upgrading them can automatically resolve transitives
        var orderedGroups = vulnerableGroups
            .OrderByDescending(g => g.HasDirect)
            .ThenBy(g => g.PackageId, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var results = new List<PackageFixResult>();

        IReadOnlyDictionary<string, NuGetVersion> outdatedMap = new Dictionary<string, NuGetVersion>(StringComparer.OrdinalIgnoreCase);
        try
        {
            logger.Debug("Outdated", "Checking for outdated package versions across solution for potential parent updates...");
            outdatedMap = await _outdatedResolver.GetOutdatedPackagesAsync(
                effectiveSlnPath,
                options.AllowMajor,
                options.ConfigFile,
                cancellationToken);
            logger.Debug("Outdated", $"Found {outdatedMap.Count} outdated package(s).");
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            logger.Debug("Outdated", $"Failed to resolve outdated packages: {ex.Message}");
        }

        logger.Debug("Fix", $"Beginning processing of {orderedGroups.Count} vulnerable package(s)...");

        for (int groupIdx = 0; groupIdx < orderedGroups.Count; groupIdx++)
        {
            var group = orderedGroups[groupIdx];
            logger.Debug("Fix", $"[{groupIdx + 1}/{orderedGroups.Count}] Processing package '{group.PackageId}' (Current: {group.MaxCurrentVersion}, Direct: {group.HasDirect})...");

            // If skip-test-projects is active, filter out test projects
            var targetOccurrences = group.Occurrences;
            if (options.SkipTestProjects)
            {
                var nonTestOccurrences = group.Occurrences
                    .Where(o => !TestProjectDetector.IsTestProject(o.ProjectPath, workingDir))
                    .ToList();

                if (nonTestOccurrences.Count == 0)
                {
                    logger.Debug("Fix", $"Skipping package '{group.PackageId}': only referenced in test projects (--skip-test-projects).");
                    results.Add(new PackageFixResult(
                        group.PackageId,
                        group.MaxCurrentVersion,
                        null,
                        group.HasDirect,
                        FixStatus.Skipped,
                        FixStrategy.None,
                        group.AllAdvisories,
                        group.Occurrences.Select(o => o.ProjectPath).Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
                        Array.Empty<string>(),
                        FallbackReason: null,
                        Attempt1FailureReason: null,
                        Attempt2FailureReason: null,
                        SkipReason: "Пакет используется только в тестовых проектах (пропущено согласно --skip-test-projects)."));
                    continue;
                }

                targetOccurrences = nonTestOccurrences;
            }

            var effectiveGroup = new VulnerablePackageGroup(
                group.PackageId,
                group.MaxCurrentVersion,
                targetOccurrences.Any(o => o.IsDirect),
                targetOccurrences,
                group.AllAdvisories);

            var affectedProjects = targetOccurrences
                .Select(o => o.ProjectPath)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            // Filter by requested severity levels (--fix-levels)
            if (options.FixLevels != null && options.FixLevels.Count > 0)
            {
                bool hasMatchingSeverity = effectiveGroup.AllAdvisories.Any(a =>
                    VulnerabilitySeverityParser.TryParse(a.Severity, out var s) && options.FixLevels.Contains(s));

                if (!hasMatchingSeverity)
                {
                    var advisoryLevels = string.Join(", ", effectiveGroup.AllAdvisories.Select(a => a.Severity).Distinct());
                    var allowedLevels = string.Join(", ", options.FixLevels.Select(s => s.ToCanonicalName()));
                    logger.Debug("Fix", $"Skipping package '{effectiveGroup.PackageId}': severity levels [{advisoryLevels}] do not match --fix-levels [{allowedLevels}].");
                    results.Add(new PackageFixResult(
                        effectiveGroup.PackageId,
                        effectiveGroup.MaxCurrentVersion,
                        null,
                        effectiveGroup.HasDirect,
                        FixStatus.Skipped,
                        FixStrategy.None,
                        effectiveGroup.AllAdvisories,
                        affectedProjects,
                        Array.Empty<string>(),
                        FallbackReason: null,
                        Attempt1FailureReason: null,
                        Attempt2FailureReason: null,
                        SkipReason: $"Уровень уязвимости ({advisoryLevels}) не входит в указанный список --fix-levels ({allowedLevels})."));
                    continue;
                }
            }

            // If an earlier package fix already resolved this vulnerability transitively, skip redundant edits
            if (!options.DryRun && results.Any(r => r.Status == FixStatus.Fixed))
            {
                logger.Debug("Fix", $"Checking if '{effectiveGroup.PackageId}' was already resolved transitively by an earlier fix...");
                var currentVulns = await scanner.ScanAsync(effectiveSlnPath, options.ConfigFile, cancellationToken);
                var currentGroup = currentVulns.FirstOrDefault(v => v.PackageId.Equals(effectiveGroup.PackageId, StringComparison.OrdinalIgnoreCase));
                bool stillVulnerableInTargets = currentGroup != null && (
                    options.SkipTestProjects
                        ? currentGroup.Occurrences.Any(o => !TestProjectDetector.IsTestProject(o.ProjectPath, workingDir))
                        : true);

                if (!stillVulnerableInTargets)
                {
                    logger.Debug("Fix", $"Package '{effectiveGroup.PackageId}' was automatically resolved by a previous package upgrade.");
                    results.Add(new PackageFixResult(
                        effectiveGroup.PackageId,
                        effectiveGroup.MaxCurrentVersion,
                        effectiveGroup.MaxCurrentVersion,
                        effectiveGroup.HasDirect,
                        FixStatus.Fixed,
                        FixStrategy.ParentUpdate,
                        effectiveGroup.AllAdvisories,
                        affectedProjects,
                        Array.Empty<string>(),
                        FallbackReason: null,
                        Attempt1FailureReason: null,
                        Attempt2FailureReason: null,
                        SkipReason: "Resolved automatically by a previous package upgrade."));
                    continue;
                }
            }

            logger.Debug("Fix", $"Resolving safe version for package '{effectiveGroup.PackageId}'...");
            var resolution = await resolver.ResolveSafeVersionAsync(effectiveGroup, options.AllowMajor, cancellationToken);
            if (!resolution.IsSafeFound)
            {
                logger.Debug("Fix", $"No compatible safe version found for '{effectiveGroup.PackageId}': {resolution.SkipReason}");
                results.Add(new PackageFixResult(
                    effectiveGroup.PackageId,
                    effectiveGroup.MaxCurrentVersion,
                    null,
                    effectiveGroup.HasDirect,
                    FixStatus.NoCompatibleFix,
                    FixStrategy.None,
                    effectiveGroup.AllAdvisories,
                    affectedProjects,
                    Array.Empty<string>(),
                    FallbackReason: null,
                    Attempt1FailureReason: null,
                    Attempt2FailureReason: null,
                    SkipReason: resolution.SkipReason));
                continue;
            }

            var safeVersion = resolution.SafeVersion!;
            logger.Debug("Fix", $"Safe version resolved for '{effectiveGroup.PackageId}': {safeVersion}");

            if (options.DryRun)
            {
                var (plannedStrategy, plannedFiles) = PlanDryRun(effectiveGroup, safeVersion, affectedProjects);
                logger.Debug("Fix", $"[DryRun] Planned strategy '{plannedStrategy}' for '{effectiveGroup.PackageId}' across {plannedFiles.Count} file(s).");
                results.Add(new PackageFixResult(
                    effectiveGroup.PackageId,
                    effectiveGroup.MaxCurrentVersion,
                    safeVersion,
                    effectiveGroup.HasDirect,
                    FixStatus.DryRunPlanned,
                    plannedStrategy,
                    effectiveGroup.AllAdvisories,
                    affectedProjects,
                    plannedFiles,
                    FallbackReason: null,
                    Attempt1FailureReason: null,
                    Attempt2FailureReason: null,
                    SkipReason: null));
                continue;
            }

            // Real fix execution
            var relevantXmlFiles = GetRelevantXmlFiles(affectedProjects);
            var snapshotManager = new FileSnapshotManager();
            logger.Debug("Fix", $"Capturing file snapshot for {relevantXmlFiles.Count} project/props file(s)...");
            snapshotManager.Capture(relevantXmlFiles);

            try
            {
                string? primaryFailure = null;
                bool primarySucceeded = false;

                // Primary Strategy: Minimal direct update or parent update
                if (effectiveGroup.HasDirect)
                {
                    logger.Debug("Fix", $"Applying Primary Strategy (DirectUpdate): Updating '{effectiveGroup.PackageId}' to '{safeVersion}' in direct references...");
                    foreach (var occ in effectiveGroup.Occurrences.Where(o => o.IsDirect))
                    {
                        var cpm = dependencyGraph.DetectCpm(occ.ProjectPath);
                        if (cpm.IsCpm && cpm.DirectoryPackagesPropsPath != null)
                        {
                            logger.Debug("Fix", $"Updating central PackageVersion in '{Path.GetFileName(cpm.DirectoryPackagesPropsPath)}' for '{effectiveGroup.PackageId}' -> '{safeVersion}'");
                            xmlPatcher.UpdateOrAddPackageVersion(cpm.DirectoryPackagesPropsPath, effectiveGroup.PackageId, safeVersion.ToNormalizedString());
                        }
                        else
                        {
                            logger.Debug("Fix", $"Updating PackageReference in '{Path.GetFileName(occ.ProjectPath)}' for '{effectiveGroup.PackageId}' -> '{safeVersion}'");
                            xmlPatcher.UpdateOrAddPackageReference(occ.ProjectPath, effectiveGroup.PackageId, safeVersion.ToNormalizedString());
                        }
                    }

                    var (valSuccess, valError) = await ValidateFixCoreAsync(effectiveSlnPath, effectiveGroup.PackageId, options.SkipTests, options.SkipTestProjects, options.ConfigFile, options.Configuration, workaroundState, cancellationToken, logger);
                    if (valSuccess)
                    {
                        primarySucceeded = true;
                        var modified = snapshotManager.GetModifiedFiles(relevantXmlFiles);
                        logger.Debug("Fix", $"Primary Strategy (DirectUpdate) succeeded for '{effectiveGroup.PackageId}'. Modified files: {string.Join(", ", modified)}");
                        results.Add(new PackageFixResult(
                            effectiveGroup.PackageId,
                            effectiveGroup.MaxCurrentVersion,
                            safeVersion,
                            effectiveGroup.HasDirect,
                            FixStatus.Fixed,
                            FixStrategy.DirectUpdate,
                            effectiveGroup.AllAdvisories,
                            affectedProjects,
                            modified,
                            FallbackReason: null,
                            Attempt1FailureReason: null,
                            Attempt2FailureReason: null,
                            SkipReason: null));
                    }
                    else
                    {
                        primaryFailure = valError;
                        logger.Debug("Fix", $"Primary Strategy (DirectUpdate) validation failed: {primaryFailure}");
                    }
                }
                else
                {
                    // Transitive: try parent update across all referencing projects
                    logger.Debug("Fix", $"Applying Primary Strategy (ParentUpdate): Searching for parent packages of '{effectiveGroup.PackageId}'...");
                    var parentCandidateMap = new Dictionary<string, (IReadOnlyList<NuGetVersion> Candidates, HashSet<string> ProjectPaths)>(StringComparer.OrdinalIgnoreCase);
                    bool allParentsHaveCandidates = true;
                    string? parentSkipReason = null;

                    foreach (var occ in effectiveGroup.Occurrences)
                    {
                        var parents = dependencyGraph.FindDirectParents(occ.ProjectPath, occ.Framework, effectiveGroup.PackageId);
                        logger.Debug("Fix", $"Project '{Path.GetFileName(occ.ProjectPath)}' ({occ.Framework}): found {parents.Count} direct parent(s) for '{effectiveGroup.PackageId}'.");
                        if (parents.Count == 0)
                        {
                            allParentsHaveCandidates = false;
                            parentSkipReason = $"No direct parents found in project assets for '{Path.GetFileName(occ.ProjectPath)}'.";
                            break;
                        }

                        foreach (var parent in parents)
                        {
                            logger.Debug("Fix", $"Finding candidate versions for parent '{parent.ParentPackageId}' (Current: {parent.CurrentVersion})...");
                            var candidates = await FindParentCandidateVersionsAsync(
                                parent.ParentPackageId,
                                parent.CurrentVersion,
                                effectiveGroup.PackageId,
                                safeVersion,
                                occ.Framework,
                                workingDir,
                                options,
                                outdatedMap,
                                cancellationToken);

                            logger.Debug("Fix", $"Parent '{parent.ParentPackageId}': found {candidates.Count} candidate version(s).");
                            if (candidates.Count > 0)
                            {
                                var targetProj = !string.IsNullOrEmpty(parent.DeclaringProjectPath) ? parent.DeclaringProjectPath : occ.ProjectPath;
                                if (!parentCandidateMap.TryGetValue(parent.ParentPackageId, out var existing))
                                {
                                    parentCandidateMap[parent.ParentPackageId] = (candidates, new HashSet<string>(StringComparer.OrdinalIgnoreCase) { targetProj });
                                }
                                else
                                {
                                    existing.ProjectPaths.Add(targetProj);
                                }
                            }
                            else
                            {
                                allParentsHaveCandidates = false;
                                parentSkipReason = $"No newer version of direct parent '{parent.ParentPackageId}' was found to resolve '{effectiveGroup.PackageId}'.";
                                break;
                            }
                        }
                        if (!allParentsHaveCandidates) break;
                    }

                    if (allParentsHaveCandidates && parentCandidateMap.Count > 0)
                    {
                        var combinations = GetCandidateCombinations(parentCandidateMap);
                        logger.Debug("Fix", $"Found {combinations.Count} parent combination(s) to test for '{effectiveGroup.PackageId}'.");
                        foreach (var combination in combinations)
                        {
                            var comboStr = string.Join(", ", combination.Select(p => $"{p.Key} {p.Value}"));
                            logger.Debug("Fix", $"Testing parent update combination: {comboStr}...");
                            foreach (var (pId, pVer) in combination)
                            {
                                var projPaths = parentCandidateMap[pId].ProjectPaths;
                                foreach (var projPath in projPaths)
                                {
                                    var cpm = dependencyGraph.DetectCpm(projPath);
                                    if (cpm.IsCpm && cpm.DirectoryPackagesPropsPath != null)
                                    {
                                        if (!relevantXmlFiles.Contains(cpm.DirectoryPackagesPropsPath, StringComparer.OrdinalIgnoreCase))
                                        {
                                            relevantXmlFiles.Add(cpm.DirectoryPackagesPropsPath);
                                            snapshotManager.Capture(new[] { cpm.DirectoryPackagesPropsPath });
                                        }
                                        xmlPatcher.UpdateOrAddPackageVersion(cpm.DirectoryPackagesPropsPath, pId, pVer.ToNormalizedString());
                                    }
                                    else
                                    {
                                        if (!relevantXmlFiles.Contains(projPath, StringComparer.OrdinalIgnoreCase))
                                        {
                                            relevantXmlFiles.Add(projPath);
                                            snapshotManager.Capture(new[] { projPath });
                                        }
                                        xmlPatcher.UpdateOrAddPackageReference(projPath, pId, pVer.ToNormalizedString());
                                    }
                                }
                            }

                            var (valSuccess, valError) = await ValidateFixCoreAsync(effectiveSlnPath, effectiveGroup.PackageId, options.SkipTests, options.SkipTestProjects, options.ConfigFile, options.Configuration, workaroundState, cancellationToken, logger);
                            if (valSuccess)
                            {
                                primarySucceeded = true;
                                var modified = snapshotManager.GetModifiedFiles(relevantXmlFiles);
                                var updatedParentInfo = string.Join(", ", combination.Select(p => $"{p.Key} -> {p.Value}"));
                                logger.Debug("Fix", $"Primary Strategy (ParentUpdate) succeeded for '{effectiveGroup.PackageId}' with [{updatedParentInfo}]. Modified files: {string.Join(", ", modified)}");
                                results.Add(new PackageFixResult(
                                    effectiveGroup.PackageId,
                                    effectiveGroup.MaxCurrentVersion,
                                    safeVersion,
                                    effectiveGroup.HasDirect,
                                    FixStatus.Fixed,
                                    FixStrategy.ParentUpdate,
                                    effectiveGroup.AllAdvisories,
                                    affectedProjects,
                                    modified,
                                    FallbackReason: null,
                                    Attempt1FailureReason: null,
                                    Attempt2FailureReason: null,
                                    SkipReason: $"Транзитивная зависимость устранена обновлением родительского пакета: {updatedParentInfo}"));
                                break;
                            }

                            snapshotManager.Rollback(relevantXmlFiles);
                            primaryFailure = valError ?? "Parent package update did not resolve the vulnerability or failed validation.";
                            logger.Debug("Fix", $"Parent candidate {comboStr} failed validation: {primaryFailure}. Trying next combination...");
                        }
                    }
                    else
                    {
                        primaryFailure = parentSkipReason ?? "No parent package update within allowed versions brings safe version.";
                        logger.Debug("Fix", $"Parent update not possible for '{effectiveGroup.PackageId}': {primaryFailure}");
                    }
                }

                if (primarySucceeded)
                {
                    continue;
                }

                // Fallback Strategy: Pinning (per-project: CPM or .csproj)
                logger.Debug("Fix", $"Rolling back primary changes. Attempting Fallback Strategy (Pinning) for '{effectiveGroup.PackageId}' -> '{safeVersion}'...");
                snapshotManager.Rollback(relevantXmlFiles);

                bool hasCpm = false;
                bool hasNonCpm = false;

                foreach (var projPath in affectedProjects)
                {
                    var cpm = dependencyGraph.DetectCpm(projPath);
                    if (cpm.IsCpm && cpm.DirectoryPackagesPropsPath != null)
                    {
                        hasCpm = true;
                        xmlPatcher.EnsureCentralTransitivePinning(cpm.DirectoryPackagesPropsPath);
                        xmlPatcher.UpdateOrAddPackageVersion(cpm.DirectoryPackagesPropsPath, effectiveGroup.PackageId, safeVersion.ToNormalizedString());
                    }
                    else
                    {
                        hasNonCpm = true;
                        xmlPatcher.UpdateOrAddPackageReference(projPath, effectiveGroup.PackageId, safeVersion.ToNormalizedString());
                    }
                }

                FixStrategy pinStrategy = (hasCpm && !hasNonCpm) ? FixStrategy.CpmPin :
                                          (!hasCpm && hasNonCpm) ? FixStrategy.CsprojPin :
                                          FixStrategy.CpmPin;

                logger.Debug("Fix", $"Validating Fallback Strategy ({pinStrategy}) for '{effectiveGroup.PackageId}'...");
                var (pinSuccess, pinError) = await ValidateFixCoreAsync(effectiveSlnPath, effectiveGroup.PackageId, options.SkipTests, options.SkipTestProjects, options.ConfigFile, options.Configuration, workaroundState, cancellationToken, logger);
                if (pinSuccess)
                {
                    var modified = snapshotManager.GetModifiedFiles(relevantXmlFiles);
                    logger.Debug("Fix", $"Fallback Strategy ({pinStrategy}) succeeded for '{effectiveGroup.PackageId}'. Modified files: {string.Join(", ", modified)}");
                    results.Add(new PackageFixResult(
                        effectiveGroup.PackageId,
                        effectiveGroup.MaxCurrentVersion,
                        safeVersion,
                        effectiveGroup.HasDirect,
                        FixStatus.Fixed,
                        pinStrategy,
                        effectiveGroup.AllAdvisories,
                        affectedProjects,
                        modified,
                        FallbackReason: primaryFailure,
                        Attempt1FailureReason: null,
                        Attempt2FailureReason: null,
                        SkipReason: null));
                }
                else
                {
                    logger.Debug("Fix", $"Fallback Strategy failed for '{effectiveGroup.PackageId}': {pinError}. Rolling back all changes.");
                    snapshotManager.Rollback(relevantXmlFiles);
                    results.Add(new PackageFixResult(
                        effectiveGroup.PackageId,
                        effectiveGroup.MaxCurrentVersion,
                        safeVersion,
                        effectiveGroup.HasDirect,
                        FixStatus.Failed,
                        FixStrategy.None,
                        effectiveGroup.AllAdvisories,
                        affectedProjects,
                        Array.Empty<string>(),
                        FallbackReason: null,
                        Attempt1FailureReason: primaryFailure,
                        Attempt2FailureReason: pinError,
                        SkipReason: null));
                }
            }
            catch
            {
                logger.Debug("Fix", $"Exception occurred while processing '{effectiveGroup.PackageId}'. Rolling back changes.");
                snapshotManager.Rollback(relevantXmlFiles);
                throw;
            }
        }

        logger.Debug("Fix", $"Completed processing of all packages. Returning {results.Count} result(s).");
        return new OrchestrationSummary(originalSlnPath, DateTimeOffset.Now, options.DryRun, results);
    }

    private (FixStrategy Strategy, IReadOnlyList<string> Files) PlanDryRun(
        VulnerablePackageGroup group,
        NuGetVersion safeVersion,
        IReadOnlyList<string> affectedProjects)
    {
        bool hasCpm = false;
        bool hasNonCpm = false;
        var plannedFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var proj in affectedProjects)
        {
            var cpm = dependencyGraph.DetectCpm(proj);
            if (cpm.IsCpm && cpm.DirectoryPackagesPropsPath != null)
            {
                hasCpm = true;
                plannedFiles.Add(cpm.DirectoryPackagesPropsPath);
            }
            else
            {
                hasNonCpm = true;
                plannedFiles.Add(proj);
            }
        }

        if (group.HasDirect)
        {
            return (FixStrategy.DirectUpdate, plannedFiles.ToList());
        }

        FixStrategy strategy = (hasCpm && !hasNonCpm) ? FixStrategy.CpmPin :
                               (!hasCpm && hasNonCpm) ? FixStrategy.CsprojPin :
                               FixStrategy.CpmPin;

        return (strategy, plannedFiles.ToList());
    }

    private List<string> GetRelevantXmlFiles(IReadOnlyList<string> affectedProjects)
    {
        var files = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var proj in affectedProjects)
        {
            files.Add(proj);
            var cpm = dependencyGraph.DetectCpm(proj);
            if (cpm.DirectoryPackagesPropsPath != null)
            {
                files.Add(cpm.DirectoryPackagesPropsPath);
            }
        }
        return files.ToList();
    }

    private async Task<IReadOnlyList<NuGetVersion>> FindParentCandidateVersionsAsync(
        string parentPackageId,
        NuGetVersion currentParentVersion,
        string transitivePackageId,
        NuGetVersion safeTransitiveVersion,
        string projectFramework,
        string workingDir,
        CliOptions options,
        IReadOnlyDictionary<string, NuGetVersion> outdatedMap,
        CancellationToken cancellationToken)
    {
        // 1. Priority 1: check nuspec dependency tree directly for minimal compatible version matching framework
        var (compVer, _) = await dependencyGraph.FindCompatibleParentUpdateAsync(
            parentPackageId,
            currentParentVersion,
            transitivePackageId,
            safeTransitiveVersion,
            projectFramework,
            options.AllowMajor,
            cancellationToken);

        if (compVer != null)
        {
            return new[] { compVer };
        }

        // 2. Gather all candidate versions from search, packageClient, and outdatedMap
        var allFound = new HashSet<NuGetVersion>();

        try
        {
            var searched = await _packageSearchResolver.SearchPackageVersionsAsync(
                parentPackageId,
                workingDir,
                options.ConfigFile,
                cancellationToken);

            foreach (var v in searched)
            {
                allFound.Add(v);
            }
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch
        {
        }

        try
        {
            var feedVersions = await resolver.PackageClient.GetPackageVersionsAsync(parentPackageId, cancellationToken);
            foreach (var v in feedVersions)
            {
                allFound.Add(v);
            }
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch
        {
        }

        if (outdatedMap.TryGetValue(parentPackageId, out var outdatedVer))
        {
            allFound.Add(outdatedVer);
        }

        var candidates = allFound
            .Where(v => !v.IsPrerelease && (options.AllowMajor || v.Major == currentParentVersion.Major) && v > currentParentVersion)
            .OrderByDescending(v => v)
            .ToList();

        return candidates;
    }

    private static List<Dictionary<string, NuGetVersion>> GetCandidateCombinations(
        Dictionary<string, (IReadOnlyList<NuGetVersion> Candidates, HashSet<string> ProjectPaths)> map)
    {
        var keys = map.Keys.ToList();
        var result = new List<Dictionary<string, NuGetVersion>>();

        void Build(int index, Dictionary<string, NuGetVersion> current)
        {
            if (result.Count >= 10) return;
            if (index == keys.Count)
            {
                result.Add(new Dictionary<string, NuGetVersion>(current, StringComparer.OrdinalIgnoreCase));
                return;
            }

            var key = keys[index];
            var candidates = map[key].Candidates;
            foreach (var cand in candidates)
            {
                current[key] = cand;
                Build(index + 1, current);
                if (result.Count >= 10) return;
            }
        }

        Build(0, new Dictionary<string, NuGetVersion>(StringComparer.OrdinalIgnoreCase));
        return result;
    }

    public Task<(bool Success, string? ErrorMessage)> ValidateFixAsync(
        string slnPath,
        string packageId,
        bool skipTests,
        CancellationToken cancellationToken) =>
        ValidateFixAsync(slnPath, packageId, skipTests, skipTestProjects: false, configFile: "", configuration: "Release", cancellationToken, null);

    public Task<(bool Success, string? ErrorMessage)> ValidateFixAsync(
        string slnPath,
        string packageId,
        bool skipTests,
        bool skipTestProjects,
        CancellationToken cancellationToken) =>
        ValidateFixAsync(slnPath, packageId, skipTests, skipTestProjects, configFile: "", configuration: "Release", cancellationToken, null);

    public Task<(bool Success, string? ErrorMessage)> ValidateFixAsync(
        string slnPath,
        string packageId,
        bool skipTests,
        bool skipTestProjects,
        string configFile,
        CancellationToken cancellationToken) =>
        ValidateFixAsync(slnPath, packageId, skipTests, skipTestProjects, configFile, configuration: "Release", cancellationToken, null);

    public Task<(bool Success, string? ErrorMessage)> ValidateFixAsync(
        string slnPath,
        string packageId,
        bool skipTests,
        bool skipTestProjects,
        string configFile,
        CancellationToken cancellationToken,
        IAppLogger? logger) =>
        ValidateFixAsync(slnPath, packageId, skipTests, skipTestProjects, configFile, configuration: "Release", cancellationToken, logger);

    public Task<(bool Success, string? ErrorMessage)> ValidateFixAsync(
        string slnPath,
        string packageId,
        bool skipTests,
        bool skipTestProjects,
        string configFile,
        string configuration,
        CancellationToken cancellationToken,
        IAppLogger? logger) =>
        ValidateFixCoreAsync(slnPath, packageId, skipTests, skipTestProjects, configFile, configuration, new BuildWorkaroundState(), cancellationToken, logger);

    private async Task<(bool Success, string? ErrorMessage)> ValidateFixCoreAsync(
        string slnPath,
        string packageId,
        bool skipTests,
        bool skipTestProjects,
        string configFile,
        string configuration,
        BuildWorkaroundState workaroundState,
        CancellationToken cancellationToken,
        IAppLogger? logger)
    {
        var log = logger ?? _logger ?? NullAppLogger.Instance;
        var workingDir = Path.GetDirectoryName(slnPath)!;
        var configArg = !string.IsNullOrWhiteSpace(configFile) ? $" --configfile \"{configFile}\"" : "";
        var configurationArg = FormatConfigurationArg(configuration);

        log.Debug("Validate", $"Running validation 'dotnet restore' for '{packageId}'...");
        var restoreResult = await runner.RunAsync(workingDir, $"restore \"{slnPath}\"{configArg}", cancellationToken);
        if (!restoreResult.Success)
        {
            var err = $"dotnet restore failed: {FormatError(restoreResult)}";
            log.Debug("Validate", err);
            return (false, err);
        }
        log.Debug("Validate", "Validation 'dotnet restore' succeeded.");

        var buildResult = await RunBuildWithStaticWebAssetsFallbackAsync(
            workingDir,
            slnPath,
            noIncremental: false,
            configurationArg,
            workaroundState,
            stage: "Validate",
            contextLabel: $"for '{packageId}'",
            log,
            cancellationToken);
        if (!buildResult.Success)
        {
            var err = $"dotnet build failed: {FormatError(buildResult)}";
            log.Debug("Validate", err);
            return (false, err);
        }
        log.Debug("Validate", "Validation 'dotnet build' succeeded.");

        if (!skipTests)
        {
            var (testSuccess, testResult, rebuildFailure) = await RunTestWithStaticWebAssetsFallbackAsync(
                workingDir,
                slnPath,
                configurationArg,
                workaroundState,
                stage: "Validate",
                contextLabel: $"for '{packageId}'",
                log,
                cancellationToken);
            if (!testSuccess)
            {
                if (rebuildFailure != null)
                {
                    var buildErr = $"dotnet build failed: {FormatError(rebuildFailure)}";
                    log.Debug("Validate", buildErr);
                    return (false, buildErr);
                }

                var err = $"dotnet test failed: {FormatError(testResult)}";
                log.Debug("Validate", err);
                return (false, err);
            }
            log.Debug("Validate", "Validation 'dotnet test' succeeded.");
        }
        else
        {
            log.Debug("Validate", "Skipping validation tests (--skip-tests is set).");
        }

        log.Debug("Validate", $"Re-scanning solution to verify fix for '{packageId}'...");
        var reScanGroups = await scanner.ScanAsync(slnPath, configFile, cancellationToken);
        var matchingGroup = reScanGroups.FirstOrDefault(g => g.PackageId.Equals(packageId, StringComparison.OrdinalIgnoreCase));
        if (matchingGroup != null)
        {
            var remainingOccurrences = skipTestProjects
                ? matchingGroup.Occurrences.Where(o => !TestProjectDetector.IsTestProject(o.ProjectPath, workingDir)).ToList()
                : matchingGroup.Occurrences.ToList();

            if (remainingOccurrences.Count > 0)
            {
                var err = $"Vulnerability for '{packageId}' was not resolved according to dotnet list package.";
                log.Debug("Validate", err);
                return (false, err);
            }
        }

        log.Debug("Validate", $"Fix validation passed for '{packageId}'.");
        return (true, null);
    }

    private async Task<ProcessResult> RunBuildWithStaticWebAssetsFallbackAsync(
        string workingDir,
        string slnPath,
        bool noIncremental,
        string configurationArg,
        BuildWorkaroundState workaroundState,
        string stage,
        string contextLabel,
        IAppLogger log,
        CancellationToken cancellationToken)
    {
        var buildSubcommand = noIncremental
            ? "build --no-restore --no-incremental"
            : "build --no-restore";
        var msbuildArgs = FormatMsBuildWorkaroundArgs(workaroundState.DisableStaticWebAssets);
        log.Debug(stage, $"Running {contextLabel} 'dotnet {buildSubcommand}{msbuildArgs}{configurationArg}' on '{slnPath}'...");
        var buildResult = await runner.RunAsync(workingDir, $"{buildSubcommand} \"{slnPath}\"{msbuildArgs}{configurationArg}", cancellationToken);

        if (!buildResult.Success && !workaroundState.DisableStaticWebAssets && IsStaticWebAssetsHotReloadError(buildResult))
        {
            workaroundState.DisableStaticWebAssets = true;
            var fallbackArgs = FormatMsBuildWorkaroundArgs(disableStaticWebAssets: true);
            log.Debug(stage, $"Detected StaticWebAssets HotReload/JSModules endpoint error {contextLabel}; retrying non-incremental build with -p:StaticWebAssetsEnabled=false...");
            buildResult = await runner.RunAsync(workingDir, $"build --no-restore --no-incremental \"{slnPath}\"{fallbackArgs}{configurationArg}", cancellationToken);
        }

        return buildResult;
    }

    private async Task<(bool Success, ProcessResult TestResult, ProcessResult? RebuildFailure)> RunTestWithStaticWebAssetsFallbackAsync(
        string workingDir,
        string slnPath,
        string configurationArg,
        BuildWorkaroundState workaroundState,
        string stage,
        string contextLabel,
        IAppLogger log,
        CancellationToken cancellationToken)
    {
        var msbuildArgs = FormatMsBuildWorkaroundArgs(workaroundState.DisableStaticWebAssets);
        log.Debug(stage, $"Running {contextLabel} 'dotnet test --no-build{msbuildArgs}{configurationArg}' on '{slnPath}'...");
        var testResult = await runner.RunAsync(workingDir, $"test --no-build \"{slnPath}\"{msbuildArgs}{configurationArg}", cancellationToken);

        if (!testResult.Success && !workaroundState.DisableStaticWebAssets && IsStaticWebAssetsHotReloadError(testResult))
        {
            workaroundState.DisableStaticWebAssets = true;
            var fallbackArgs = FormatMsBuildWorkaroundArgs(disableStaticWebAssets: true);
            log.Debug(stage, $"Detected StaticWebAssets HotReload/JSModules endpoint error during test {contextLabel}; rebuilding with -p:StaticWebAssetsEnabled=false and retrying test...");
            var rebuildResult = await runner.RunAsync(workingDir, $"build --no-restore --no-incremental \"{slnPath}\"{fallbackArgs}{configurationArg}", cancellationToken);
            if (!rebuildResult.Success)
            {
                return (false, testResult, rebuildResult);
            }

            testResult = await runner.RunAsync(workingDir, $"test --no-build \"{slnPath}\"{fallbackArgs}{configurationArg}", cancellationToken);
        }

        return (testResult.Success, testResult, null);
    }

    /// <summary>
    /// Detects .NET SDK StaticWebAssets JSModules / BlazorWeb.HotReload endpoint errors
    /// (e.g. dotnet/sdk#56656 and dotnet/aspnetcore#70014 in .NET 11 SDK).
    /// </summary>
    public static bool IsStaticWebAssetsHotReloadError(ProcessResult result)
    {
        var combined = string.Concat(result.StandardError, "\n", result.StandardOutput);
        if (string.IsNullOrWhiteSpace(combined))
        {
            return false;
        }

        if (combined.Contains("The following scoped css bundles do not have matching endpoints", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        bool mentionsHotReloadAsset =
            combined.Contains("Microsoft.NET.Sdk.BlazorWeb.HotReload", StringComparison.OrdinalIgnoreCase) ||
            combined.Contains("Microsoft.NET.Sdk.BlazorWeb.DotNetWatch", StringComparison.OrdinalIgnoreCase);

        return mentionsHotReloadAsset && (
            combined.Contains("matching endpoints", StringComparison.OrdinalIgnoreCase) ||
            combined.Contains("Conflicting assets with the same target path", StringComparison.OrdinalIgnoreCase));
    }

    internal static string FormatMsBuildWorkaroundArgs(bool disableStaticWebAssets) =>
        disableStaticWebAssets
            ? " -p:EnableHotReloadInRuntimeConfigDevFile=false -p:StaticWebAssetsEnabled=false"
            : " -p:EnableHotReloadInRuntimeConfigDevFile=false";

    private sealed class BuildWorkaroundState
    {
        public bool DisableStaticWebAssets { get; set; }
    }

    private static string FormatConfigurationArg(string? configuration)
    {
        if (string.IsNullOrWhiteSpace(configuration))
        {
            return string.Empty;
        }

        var trimmed = configuration.Trim();
        return trimmed.Any(char.IsWhiteSpace) ? $" -c \"{trimmed}\"" : $" -c {trimmed}";
    }

    private static string FormatError(ProcessResult result)
    {
        var combined = (result.StandardError + Environment.NewLine + result.StandardOutput).Trim();
        var lines = combined.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
            .Where(l => l.Contains("error", StringComparison.OrdinalIgnoreCase) ||
                        l.Contains("failed", StringComparison.OrdinalIgnoreCase) ||
                        l.Contains("ошибка", StringComparison.OrdinalIgnoreCase) ||
                        l.Contains("сбой", StringComparison.OrdinalIgnoreCase) ||
                        l.Contains("не пройдено", StringComparison.OrdinalIgnoreCase) ||
                        l.Contains("NU1", StringComparison.OrdinalIgnoreCase) ||
                        l.Contains("CS", StringComparison.OrdinalIgnoreCase))
            .Take(3)
            .ToList();

        if (lines.Count > 0)
        {
            return string.Join("; ", lines);
        }

        if (!string.IsNullOrWhiteSpace(result.StandardError))
        {
            var errTrimmed = result.StandardError.Trim();
            return errTrimmed.Length > 300 ? errTrimmed[..300] + "..." : errTrimmed;
        }

        var allLines = combined.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
        if (allLines.Length > 0)
        {
            var lastLines = string.Join("; ", allLines.TakeLast(3));
            return lastLines.Length > 300 ? lastLines[..300] + "..." : lastLines;
        }

        return combined.Length > 200 ? combined[..200] + "..." : combined;
    }
}
