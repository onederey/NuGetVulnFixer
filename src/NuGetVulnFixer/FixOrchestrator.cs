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
    IPackageSearchResolver? packageSearchResolver = null)
{
    private readonly IOutdatedPackageResolver _outdatedResolver = outdatedResolver ?? new DotnetOutdatedPackageResolver(runner);
    private readonly IPackageSearchResolver _packageSearchResolver = packageSearchResolver ?? new DotnetPackageSearchResolver(runner);

    public async Task<OrchestrationSummary> RunAsync(CliOptions options, CancellationToken cancellationToken = default)
    {
        var originalSlnPath = options.SlnPath;
        var workingDir = Path.GetDirectoryName(originalSlnPath)!;

        // Automatically sanitize .shproj from .sln in-memory/temp to prevent MSBuild CodeSharing errors
        using var sanitizer = SolutionSanitizer.Create(originalSlnPath);
        var effectiveSlnPath = sanitizer.EffectiveSlnPath;

        // Skip entire solution if --skip-test-solutions is set and solution has test projects
        if (options.SkipTestSolutions && File.Exists(effectiveSlnPath))
        {
            var slnText = await File.ReadAllTextAsync(effectiveSlnPath, cancellationToken);
            var projPaths = SolutionProjectExtractor.GetProjectPaths(slnText, workingDir);
            if (projPaths.Any(p => TestProjectDetector.IsTestProject(p, workingDir)))
            {
                if (options.Verbose)
                {
                    Console.WriteLine("Solution contains test projects and --skip-test-solutions was specified. Skipping solution.");
                }
                return new OrchestrationSummary(originalSlnPath, DateTimeOffset.Now, options.DryRun, Array.Empty<PackageFixResult>());
            }
        }

        // Preflight Check: restore
        var configArg = !string.IsNullOrWhiteSpace(options.ConfigFile) ? $" --configfile \"{options.ConfigFile}\"" : "";
        var restorePreflight = await runner.RunAsync(workingDir, $"restore \"{effectiveSlnPath}\"{configArg}", cancellationToken);
        if (!restorePreflight.Success)
        {
            throw new InvalidOperationException($"Initial 'dotnet restore' failed before any changes:{Environment.NewLine}{FormatError(restorePreflight)}");
        }

        // Preflight Check: build
        var buildPreflight = await runner.RunAsync(workingDir, $"build --no-restore \"{effectiveSlnPath}\"", cancellationToken);
        if (!buildPreflight.Success)
        {
            throw new InvalidOperationException($"Initial 'dotnet build --no-restore' failed before any changes:{Environment.NewLine}{FormatError(buildPreflight)}");
        }

        // Preflight Check: tests (ensure baseline is green before modifying dependencies)
        if (!options.SkipTests && !options.DryRun)
        {
            var testPreflight = await runner.RunAsync(workingDir, $"test --no-build \"{effectiveSlnPath}\"", cancellationToken);
            if (!testPreflight.Success)
            {
                throw new InvalidOperationException($"Initial 'dotnet test' failed before any changes. Please fix existing test failures first or run with --skip-tests:{Environment.NewLine}{FormatError(testPreflight)}");
            }
        }

        var vulnerableGroups = await scanner.ScanAsync(effectiveSlnPath, options.ConfigFile, cancellationToken);
        if (vulnerableGroups.Count == 0)
        {
            return new OrchestrationSummary(originalSlnPath, DateTimeOffset.Now, options.DryRun, Array.Empty<PackageFixResult>());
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
            outdatedMap = await _outdatedResolver.GetOutdatedPackagesAsync(
                effectiveSlnPath,
                options.AllowMajor,
                options.ConfigFile,
                cancellationToken);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch
        {
        }

        foreach (var group in orderedGroups)
        {
            // If skip-test-projects is active, filter out test projects
            var targetOccurrences = group.Occurrences;
            if (options.SkipTestProjects)
            {
                var nonTestOccurrences = group.Occurrences
                    .Where(o => !TestProjectDetector.IsTestProject(o.ProjectPath, workingDir))
                    .ToList();

                if (nonTestOccurrences.Count == 0)
                {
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
                var currentVulns = await scanner.ScanAsync(effectiveSlnPath, options.ConfigFile, cancellationToken);
                var currentGroup = currentVulns.FirstOrDefault(v => v.PackageId.Equals(effectiveGroup.PackageId, StringComparison.OrdinalIgnoreCase));
                bool stillVulnerableInTargets = currentGroup != null && (
                    options.SkipTestProjects
                        ? currentGroup.Occurrences.Any(o => !TestProjectDetector.IsTestProject(o.ProjectPath, workingDir))
                        : true);

                if (!stillVulnerableInTargets)
                {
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

            var resolution = await resolver.ResolveSafeVersionAsync(effectiveGroup, options.AllowMajor, cancellationToken);
            if (!resolution.IsSafeFound)
            {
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

            if (options.DryRun)
            {
                var (plannedStrategy, plannedFiles) = PlanDryRun(effectiveGroup, safeVersion, affectedProjects);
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
            snapshotManager.Capture(relevantXmlFiles);

            try
            {
                string? primaryFailure = null;
                bool primarySucceeded = false;

            // Primary Strategy: Minimal direct update or parent update
            if (effectiveGroup.HasDirect)
            {
                foreach (var occ in effectiveGroup.Occurrences.Where(o => o.IsDirect))
                {
                    var cpm = dependencyGraph.DetectCpm(occ.ProjectPath);
                    if (cpm.IsCpm && cpm.DirectoryPackagesPropsPath != null)
                    {
                        xmlPatcher.UpdateOrAddPackageVersion(cpm.DirectoryPackagesPropsPath, effectiveGroup.PackageId, safeVersion.ToNormalizedString());
                    }
                    else
                    {
                        xmlPatcher.UpdateOrAddPackageReference(occ.ProjectPath, effectiveGroup.PackageId, safeVersion.ToNormalizedString());
                    }
                }

                var (valSuccess, valError) = await ValidateFixAsync(effectiveSlnPath, effectiveGroup.PackageId, options.SkipTests, options.SkipTestProjects, options.ConfigFile, cancellationToken);
                if (valSuccess)
                {
                    primarySucceeded = true;
                    var modified = snapshotManager.GetModifiedFiles(relevantXmlFiles);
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
                }
            }
            else
            {
                // Transitive: try parent update across all referencing projects
                var parentCandidateMap = new Dictionary<string, (IReadOnlyList<NuGetVersion> Candidates, HashSet<string> ProjectPaths)>(StringComparer.OrdinalIgnoreCase);
                bool allParentsHaveCandidates = true;
                string? parentSkipReason = null;

                foreach (var occ in effectiveGroup.Occurrences)
                {
                    var parents = dependencyGraph.FindDirectParents(occ.ProjectPath, occ.Framework, effectiveGroup.PackageId);
                    if (parents.Count == 0)
                    {
                        allParentsHaveCandidates = false;
                        parentSkipReason = $"No direct parents found in project assets for '{Path.GetFileName(occ.ProjectPath)}'.";
                        break;
                    }

                    foreach (var parent in parents)
                    {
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
                    foreach (var combination in combinations)
                    {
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

                        var (valSuccess, valError) = await ValidateFixAsync(effectiveSlnPath, effectiveGroup.PackageId, options.SkipTests, options.SkipTestProjects, options.ConfigFile, cancellationToken);
                        if (valSuccess)
                        {
                            primarySucceeded = true;
                            var modified = snapshotManager.GetModifiedFiles(relevantXmlFiles);
                            var updatedParentInfo = string.Join(", ", combination.Select(p => $"{p.Key} -> {p.Value}"));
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

                        if (options.Verbose)
                        {
                            var comboStr = string.Join(", ", combination.Select(p => $"{p.Key} {p.Value}"));
                            Console.WriteLine($"[Parent Candidate] {comboStr} failed validation: {primaryFailure}. Trying next compatible version...");
                        }
                    }
                }
                else
                {
                    primaryFailure = parentSkipReason ?? "No parent package update within allowed versions brings safe version.";
                }
            }

            if (primarySucceeded)
            {
                continue;
            }

            // Fallback Strategy: Pinning (per-project: CPM or .csproj)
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

            var (pinSuccess, pinError) = await ValidateFixAsync(effectiveSlnPath, effectiveGroup.PackageId, options.SkipTests, options.SkipTestProjects, options.ConfigFile, cancellationToken);
            if (pinSuccess)
            {
                var modified = snapshotManager.GetModifiedFiles(relevantXmlFiles);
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
            snapshotManager.Rollback(relevantXmlFiles);
            throw;
        }
    }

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
        ValidateFixAsync(slnPath, packageId, skipTests, skipTestProjects: false, configFile: "", cancellationToken);

    public Task<(bool Success, string? ErrorMessage)> ValidateFixAsync(
        string slnPath,
        string packageId,
        bool skipTests,
        bool skipTestProjects,
        CancellationToken cancellationToken) =>
        ValidateFixAsync(slnPath, packageId, skipTests, skipTestProjects, configFile: "", cancellationToken);

    public async Task<(bool Success, string? ErrorMessage)> ValidateFixAsync(
        string slnPath,
        string packageId,
        bool skipTests,
        bool skipTestProjects,
        string configFile,
        CancellationToken cancellationToken)
    {
        var workingDir = Path.GetDirectoryName(slnPath)!;
        var configArg = !string.IsNullOrWhiteSpace(configFile) ? $" --configfile \"{configFile}\"" : "";

        var restoreResult = await runner.RunAsync(workingDir, $"restore \"{slnPath}\"{configArg}", cancellationToken);
        if (!restoreResult.Success)
        {
            return (false, $"dotnet restore failed: {FormatError(restoreResult)}");
        }

        var buildResult = await runner.RunAsync(workingDir, $"build --no-restore \"{slnPath}\"", cancellationToken);
        if (!buildResult.Success)
        {
            return (false, $"dotnet build failed: {FormatError(buildResult)}");
        }

        if (!skipTests)
        {
            var testResult = await runner.RunAsync(workingDir, $"test --no-build \"{slnPath}\"", cancellationToken);
            if (!testResult.Success)
            {
                return (false, $"dotnet test failed: {FormatError(testResult)}");
            }
        }

        var reScanGroups = await scanner.ScanAsync(slnPath, configFile, cancellationToken);
        var matchingGroup = reScanGroups.FirstOrDefault(g => g.PackageId.Equals(packageId, StringComparison.OrdinalIgnoreCase));
        if (matchingGroup != null)
        {
            var remainingOccurrences = skipTestProjects
                ? matchingGroup.Occurrences.Where(o => !TestProjectDetector.IsTestProject(o.ProjectPath, workingDir)).ToList()
                : matchingGroup.Occurrences.ToList();

            if (remainingOccurrences.Count > 0)
            {
                return (false, $"Vulnerability for '{packageId}' was not resolved according to dotnet list package.");
            }
        }

        return (true, null);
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
