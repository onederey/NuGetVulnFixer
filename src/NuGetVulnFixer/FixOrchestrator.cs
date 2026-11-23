using NuGet.Versioning;

namespace NuGetVulnFixer;

public enum FixStatus
{
    Fixed,
    DryRunPlanned,
    NoCompatibleFix,
    Failed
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
    XmlProjectPatcher xmlPatcher)
{
    public async Task<OrchestrationSummary> RunAsync(CliOptions options, CancellationToken cancellationToken = default)
    {
        var slnPath = options.SlnPath;
        var workingDir = Path.GetDirectoryName(slnPath)!;

        // Preflight Check
        var restorePreflight = await runner.RunAsync(workingDir, $"restore \"{slnPath}\"", cancellationToken);
        if (!restorePreflight.Success)
        {
            throw new InvalidOperationException($"Initial 'dotnet restore' failed before any changes:{Environment.NewLine}{FormatError(restorePreflight)}");
        }

        var buildPreflight = await runner.RunAsync(workingDir, $"build --no-restore \"{slnPath}\"", cancellationToken);
        if (!buildPreflight.Success)
        {
            throw new InvalidOperationException($"Initial 'dotnet build --no-restore' failed before any changes:{Environment.NewLine}{FormatError(buildPreflight)}");
        }

        var vulnerableGroups = await scanner.ScanAsync(slnPath, cancellationToken);
        if (vulnerableGroups.Count == 0)
        {
            return new OrchestrationSummary(slnPath, DateTimeOffset.Now, options.DryRun, Array.Empty<PackageFixResult>());
        }

        var results = new List<PackageFixResult>();

        foreach (var group in vulnerableGroups)
        {
            var affectedProjects = group.Occurrences
                .Select(o => o.ProjectPath)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            var resolution = await resolver.ResolveSafeVersionAsync(group, options.AllowMajor, cancellationToken);
            if (!resolution.IsSafeFound)
            {
                results.Add(new PackageFixResult(
                    group.PackageId,
                    group.MaxCurrentVersion,
                    null,
                    group.HasDirect,
                    FixStatus.NoCompatibleFix,
                    FixStrategy.None,
                    group.AllAdvisories,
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
                var (plannedStrategy, plannedFiles) = PlanDryRun(group, safeVersion, affectedProjects);
                results.Add(new PackageFixResult(
                    group.PackageId,
                    group.MaxCurrentVersion,
                    safeVersion,
                    group.HasDirect,
                    FixStatus.DryRunPlanned,
                    plannedStrategy,
                    group.AllAdvisories,
                    affectedProjects,
                    plannedFiles,
                    FallbackReason: null,
                    Attempt1FailureReason: null,
                    Attempt2FailureReason: null,
                    SkipReason: null));
                continue;
            }

            // Real fix execution
            var relevantXmlFiles = GetRelevantXmlFiles(group, affectedProjects);
            var snapshotManager = new FileSnapshotManager();
            snapshotManager.Capture(relevantXmlFiles);

            string? attempt1Failure = null;
            bool attempt1Succeeded = false;

            // Attempt 1: Minimal update
            if (group.HasDirect)
            {
                foreach (var occ in group.Occurrences.Where(o => o.IsDirect))
                {
                    var cpm = dependencyGraph.DetectCpm(occ.ProjectPath);
                    if (cpm.IsCpm && cpm.DirectoryPackagesPropsPath != null)
                    {
                        xmlPatcher.UpdateOrAddPackageVersion(cpm.DirectoryPackagesPropsPath, group.PackageId, safeVersion.ToNormalizedString());
                    }
                    else
                    {
                        xmlPatcher.UpdateOrAddPackageReference(occ.ProjectPath, group.PackageId, safeVersion.ToNormalizedString());
                    }
                }

                var (valSuccess, valError) = await ValidateFixAsync(slnPath, group.PackageId, options.SkipTests, cancellationToken);
                if (valSuccess)
                {
                    attempt1Succeeded = true;
                    var modified = snapshotManager.GetModifiedFiles(relevantXmlFiles);
                    results.Add(new PackageFixResult(
                        group.PackageId,
                        group.MaxCurrentVersion,
                        safeVersion,
                        group.HasDirect,
                        FixStatus.Fixed,
                        FixStrategy.DirectUpdate,
                        group.AllAdvisories,
                        affectedProjects,
                        modified,
                        FallbackReason: null,
                        Attempt1FailureReason: null,
                        Attempt2FailureReason: null,
                        SkipReason: null));
                }
                else
                {
                    attempt1Failure = valError;
                }
            }
            else
            {
                // Transitive: try parent update
                var parentUpdates = new Dictionary<string, (string ParentId, NuGetVersion Version, string ProjectPath)>();
                bool allParentsHaveFix = true;
                string? parentSkipReason = null;

                foreach (var occ in group.Occurrences)
                {
                    var parents = dependencyGraph.FindDirectParents(occ.ProjectPath, occ.Framework, group.PackageId);
                    if (parents.Count == 0)
                    {
                        allParentsHaveFix = false;
                        parentSkipReason = $"No direct parents found in project assets for '{Path.GetFileName(occ.ProjectPath)}'.";
                        break;
                    }

                    foreach (var parent in parents)
                    {
                        var (compVer, reason) = await dependencyGraph.FindCompatibleParentUpdateAsync(
                            parent.ParentPackageId,
                            parent.CurrentVersion,
                            group.PackageId,
                            safeVersion,
                            occ.Framework,
                            cancellationToken);

                        if (compVer != null)
                        {
                            parentUpdates[parent.ParentPackageId] = (parent.ParentPackageId, compVer, occ.ProjectPath);
                        }
                        else
                        {
                            allParentsHaveFix = false;
                            parentSkipReason = reason;
                            break;
                        }
                    }
                    if (!allParentsHaveFix) break;
                }

                if (allParentsHaveFix && parentUpdates.Count > 0)
                {
                    foreach (var update in parentUpdates.Values)
                    {
                        var cpm = dependencyGraph.DetectCpm(update.ProjectPath);
                        if (cpm.IsCpm && cpm.DirectoryPackagesPropsPath != null)
                        {
                            xmlPatcher.UpdateOrAddPackageVersion(cpm.DirectoryPackagesPropsPath, update.ParentId, update.Version.ToNormalizedString());
                        }
                        else
                        {
                            xmlPatcher.UpdateOrAddPackageReference(update.ProjectPath, update.ParentId, update.Version.ToNormalizedString());
                        }
                    }

                    var (valSuccess, valError) = await ValidateFixAsync(slnPath, group.PackageId, options.SkipTests, cancellationToken);
                    if (valSuccess)
                    {
                        attempt1Succeeded = true;
                        var modified = snapshotManager.GetModifiedFiles(relevantXmlFiles);
                        results.Add(new PackageFixResult(
                            group.PackageId,
                            group.MaxCurrentVersion,
                            safeVersion,
                            group.HasDirect,
                            FixStatus.Fixed,
                            FixStrategy.ParentUpdate,
                            group.AllAdvisories,
                            affectedProjects,
                            modified,
                            FallbackReason: null,
                            Attempt1FailureReason: null,
                            Attempt2FailureReason: null,
                            SkipReason: null));
                    }
                    else
                    {
                        attempt1Failure = valError;
                    }
                }
                else
                {
                    attempt1Failure = parentSkipReason ?? "No direct parent update within same major brings safe version.";
                }
            }

            if (attempt1Succeeded)
            {
                continue;
            }

            // Attempt 2: Fallback to Pinning
            snapshotManager.Rollback(relevantXmlFiles);

            bool anyCpm = false;
            var cpmPropsPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var projPath in affectedProjects)
            {
                var cpm = dependencyGraph.DetectCpm(projPath);
                if (cpm.IsCpm && cpm.DirectoryPackagesPropsPath != null)
                {
                    anyCpm = true;
                    cpmPropsPaths.Add(cpm.DirectoryPackagesPropsPath);
                }
            }

            FixStrategy pinStrategy;
            if (anyCpm && cpmPropsPaths.Count > 0)
            {
                pinStrategy = FixStrategy.CpmPin;
                foreach (var propsPath in cpmPropsPaths)
                {
                    xmlPatcher.EnsureCentralTransitivePinning(propsPath);
                    xmlPatcher.UpdateOrAddPackageVersion(propsPath, group.PackageId, safeVersion.ToNormalizedString());
                }
            }
            else
            {
                pinStrategy = FixStrategy.CsprojPin;
                foreach (var projPath in affectedProjects)
                {
                    xmlPatcher.UpdateOrAddPackageReference(projPath, group.PackageId, safeVersion.ToNormalizedString());
                }
            }

            var (pinSuccess, pinError) = await ValidateFixAsync(slnPath, group.PackageId, options.SkipTests, cancellationToken);
            if (pinSuccess)
            {
                var modified = snapshotManager.GetModifiedFiles(relevantXmlFiles);
                results.Add(new PackageFixResult(
                    group.PackageId,
                    group.MaxCurrentVersion,
                    safeVersion,
                    group.HasDirect,
                    FixStatus.Fixed,
                    pinStrategy,
                    group.AllAdvisories,
                    affectedProjects,
                    modified,
                    FallbackReason: attempt1Failure,
                    Attempt1FailureReason: null,
                    Attempt2FailureReason: null,
                    SkipReason: null));
            }
            else
            {
                snapshotManager.Rollback(relevantXmlFiles);
                results.Add(new PackageFixResult(
                    group.PackageId,
                    group.MaxCurrentVersion,
                    safeVersion,
                    group.HasDirect,
                    FixStatus.Failed,
                    FixStrategy.None,
                    group.AllAdvisories,
                    affectedProjects,
                    Array.Empty<string>(),
                    FallbackReason: null,
                    Attempt1FailureReason: attempt1Failure,
                    Attempt2FailureReason: pinError,
                    SkipReason: null));
            }
        }

        return new OrchestrationSummary(slnPath, DateTimeOffset.Now, options.DryRun, results);
    }

    private (FixStrategy Strategy, IReadOnlyList<string> Files) PlanDryRun(
        VulnerablePackageGroup group,
        NuGetVersion safeVersion,
        IReadOnlyList<string> affectedProjects)
    {
        bool anyCpm = false;
        var propsPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var proj in affectedProjects)
        {
            var cpm = dependencyGraph.DetectCpm(proj);
            if (cpm.IsCpm && cpm.DirectoryPackagesPropsPath != null)
            {
                anyCpm = true;
                propsPaths.Add(cpm.DirectoryPackagesPropsPath);
            }
        }

        if (group.HasDirect)
        {
            var files = anyCpm ? propsPaths.ToList() : affectedProjects.ToList();
            return (FixStrategy.DirectUpdate, files);
        }

        if (anyCpm)
        {
            return (FixStrategy.CpmPin, propsPaths.ToList());
        }

        return (FixStrategy.CsprojPin, affectedProjects.ToList());
    }

    private List<string> GetRelevantXmlFiles(VulnerablePackageGroup group, IReadOnlyList<string> affectedProjects)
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

    public async Task<(bool Success, string? ErrorMessage)> ValidateFixAsync(
        string slnPath,
        string packageId,
        bool skipTests,
        CancellationToken cancellationToken)
    {
        var workingDir = Path.GetDirectoryName(slnPath)!;

        var restoreResult = await runner.RunAsync(workingDir, $"restore \"{slnPath}\"", cancellationToken);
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

        var reScanGroups = await scanner.ScanAsync(slnPath, cancellationToken);
        if (reScanGroups.Any(g => g.PackageId.Equals(packageId, StringComparison.OrdinalIgnoreCase)))
        {
            return (false, $"Vulnerability for '{packageId}' was not resolved according to dotnet list package.");
        }

        return (true, null);
    }

    private static string FormatError(ProcessResult result)
    {
        var combined = (result.StandardError + Environment.NewLine + result.StandardOutput).Trim();
        var lines = combined.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
            .Where(l => l.Contains("error", StringComparison.OrdinalIgnoreCase) ||
                        l.Contains("failed", StringComparison.OrdinalIgnoreCase) ||
                        l.Contains("NU1", StringComparison.OrdinalIgnoreCase) ||
                        l.Contains("CS", StringComparison.OrdinalIgnoreCase))
            .Take(3)
            .ToList();

        if (lines.Count > 0)
        {
            return string.Join("; ", lines);
        }

        return combined.Length > 200 ? combined[..200] + "..." : combined;
    }
}
