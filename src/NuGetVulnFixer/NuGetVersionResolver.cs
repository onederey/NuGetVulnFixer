using NuGet.Common;
using NuGet.Configuration;
using NuGet.Frameworks;
using NuGet.Packaging;
using NuGet.Protocol;
using NuGet.Protocol.Core.Types;
using NuGet.Versioning;

namespace NuGetVulnFixer;

public sealed record VersionResolutionResult(
    bool IsSafeFound,
    NuGetVersion? SafeVersion,
    string? SkipReason);

public interface INuGetPackageClient
{
    Task<IReadOnlyList<VersionRange>> GetVulnerabilityRangesAsync(string packageId, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<NuGetVersion>> GetPackageVersionsAsync(string packageId, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<PackageDependencyGroup>> GetPackageDependencyGroupsAsync(string packageId, NuGetVersion version, CancellationToken cancellationToken = default);
}

public sealed class NuGetFeedClient : INuGetPackageClient
{
    private readonly IReadOnlyList<SourceRepository> _repositories;
    private readonly bool _verbose;
    private readonly IAppLogger _logger;

    public NuGetFeedClient(string slnDir, string configFile = "", bool verbose = false, IAppLogger? logger = null)
    {
        _verbose = verbose;
        _logger = logger ?? new ConsoleAppLogger(verbose);

        ISettings settings;
        if (!string.IsNullOrWhiteSpace(configFile) && File.Exists(configFile))
        {
            var fullPath = Path.GetFullPath(configFile);
            settings = Settings.LoadSpecificSettings(Path.GetDirectoryName(fullPath)!, Path.GetFileName(fullPath));
        }
        else
        {
            settings = Settings.LoadDefaultSettings(slnDir);
        }

        var sourceProvider = new PackageSourceProvider(settings);
        var sources = sourceProvider.LoadPackageSources().Where(s => s.IsEnabled).ToList();

        _logger.Debug("NuGet", $"Loaded {sources.Count} package source(s):");
        foreach (var s in sources)
        {
            _logger.Debug("NuGet", $"  - {s.Name}: {s.Source}");
        }

        var repos = new List<SourceRepository>();
        foreach (var source in sources)
        {
            repos.Add(Repository.Factory.GetCoreV3(source));
        }
        _repositories = repos;
    }

    public async Task<IReadOnlyList<VersionRange>> GetVulnerabilityRangesAsync(string packageId, CancellationToken cancellationToken = default)
    {
        var ranges = new List<VersionRange>();
        using var cacheContext = new SourceCacheContext();
        var logger = NullLogger.Instance;

        foreach (var repo in _repositories)
        {
            try
            {
                var vulnResource = await repo.GetResourceAsync<IVulnerabilityInfoResource>(cancellationToken);
                if (vulnResource == null) continue;

                var result = await vulnResource.GetVulnerabilityInfoAsync(cacheContext, logger, cancellationToken);
                if (result?.KnownVulnerabilities == null) continue;

                foreach (var dict in result.KnownVulnerabilities)
                {
                    if (dict.TryGetValue(packageId, out var infos) ||
                        dict.TryGetValue(packageId.ToLowerInvariant(), out infos))
                    {
                        ranges.AddRange(infos.Select(i => i.Versions));
                    }
                }
            }
            catch (Exception ex)
            {
                _logger.Debug("NuGet", $"Failed to get vulnerability ranges for '{packageId}' from source '{repo.PackageSource.Name}': {ex.Message}");
            }
        }

        _logger.Debug("NuGet", $"Package '{packageId}': retrieved {ranges.Count} vulnerability range(s).");
        return ranges;
    }

    public async Task<IReadOnlyList<NuGetVersion>> GetPackageVersionsAsync(string packageId, CancellationToken cancellationToken = default)
    {
        var allVersions = new HashSet<NuGetVersion>();
        using var cacheContext = new SourceCacheContext();
        var logger = NullLogger.Instance;

        foreach (var repo in _repositories)
        {
            try
            {
                var findResource = await repo.GetResourceAsync<FindPackageByIdResource>(cancellationToken);
                if (findResource == null) continue;

                var versions = await findResource.GetAllVersionsAsync(packageId, cacheContext, logger, cancellationToken);
                foreach (var v in versions)
                {
                    allVersions.Add(v);
                }
            }
            catch (Exception ex)
            {
                _logger.Debug("NuGet", $"Failed to get package versions for '{packageId}' from source '{repo.PackageSource.Name}': {ex.Message}");
            }
        }

        _logger.Debug("NuGet", $"Package '{packageId}': retrieved {allVersions.Count} total version(s) from feed(s).");
        return allVersions.OrderBy(v => v).ToList();
    }

    public async Task<IReadOnlyList<PackageDependencyGroup>> GetPackageDependencyGroupsAsync(
        string packageId,
        NuGetVersion version,
        CancellationToken cancellationToken = default)
    {
        using var cacheContext = new SourceCacheContext();
        var logger = NullLogger.Instance;

        foreach (var repo in _repositories)
        {
            try
            {
                var findResource = await repo.GetResourceAsync<FindPackageByIdResource>(cancellationToken);
                if (findResource == null) continue;

                var info = await findResource.GetDependencyInfoAsync(packageId, version, cacheContext, logger, cancellationToken);
                if (info?.DependencyGroups != null && info.DependencyGroups.Any())
                {
                    return info.DependencyGroups.ToList();
                }
            }
            catch (Exception ex)
            {
                _logger.Debug("NuGet", $"Failed to get dependency groups for '{packageId} {version}' from source '{repo.PackageSource.Name}': {ex.Message}");
            }
        }

        return Array.Empty<PackageDependencyGroup>();
    }
}

public sealed class NuGetVersionResolver(
    INuGetPackageClient packageClient,
    IPackageSearchResolver? packageSearchResolver = null,
    string? workingDir = null,
    string? configFile = null,
    IAppLogger? logger = null)
{
    private readonly IAppLogger _logger = logger ?? NullAppLogger.Instance;
    public INuGetPackageClient PackageClient => packageClient;

    public async Task<VersionResolutionResult> ResolveSafeVersionAsync(
        VulnerablePackageGroup packageGroup,
        bool allowMajor,
        CancellationToken cancellationToken = default)
    {
        var packageId = packageGroup.PackageId;
        var maxCurrentVersion = packageGroup.MaxCurrentVersion;

        _logger.Debug("Resolve", $"Resolving safe version for '{packageId}' (max current: {maxCurrentVersion}, allowMajor: {allowMajor})...");

        var vulnRanges = await packageClient.GetVulnerabilityRangesAsync(packageId, cancellationToken);
        var allVersions = (await packageClient.GetPackageVersionsAsync(packageId, cancellationToken)).ToList();

        if (allVersions.Count == 0 && packageSearchResolver != null && !string.IsNullOrEmpty(workingDir))
        {
            _logger.Debug("Resolve", $"No versions in feed client for '{packageId}', attempting dotnet package search fallback...");
            try
            {
                var searched = await packageSearchResolver.SearchPackageVersionsAsync(packageId, workingDir, configFile ?? "", cancellationToken);
                allVersions.AddRange(searched);
                _logger.Debug("Resolve", $"Package search fallback found {searched.Count} version(s) for '{packageId}'.");
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                _logger.Debug("Resolve", $"Package search fallback failed for '{packageId}': {ex.Message}");
            }
        }

        if (allVersions.Count == 0)
        {
            _logger.Debug("Resolve", $"No versions found for package '{packageId}' in configured feeds.");
            return new VersionResolutionResult(false, null, $"No versions found for package '{packageId}' in configured feeds.");
        }

        int? minTfmMajor = GetMinTfmMajor(packageGroup.Occurrences);
        bool isFrameworkPackage = IsFrameworkAlignedPackage(packageId);

        var stableVersionsAboveCurrent = allVersions
            .Where(v => !v.IsPrerelease && v > maxCurrentVersion)
            .OrderBy(v => v)
            .ToList();

        var safeCandidates = stableVersionsAboveCurrent
            .Where(v => !vulnRanges.Any(r => r.Satisfies(v)))
            .ToList();

        _logger.Debug("Resolve", $"Package '{packageId}': {allVersions.Count} total versions, {stableVersionsAboveCurrent.Count} stable versions above {maxCurrentVersion}, {safeCandidates.Count} safe candidate(s).");

        if (safeCandidates.Count == 0)
        {
            var prereleaseSafe = allVersions
                .Where(v => v.IsPrerelease && v > maxCurrentVersion && !vulnRanges.Any(r => r.Satisfies(v)))
                .ToList();

            if (prereleaseSafe.Count > 0)
            {
                _logger.Debug("Resolve", $"Package '{packageId}': safe versions exist only as prerelease.");
                return new VersionResolutionResult(false, null, "Safe versions exist only as prerelease.");
            }

            _logger.Debug("Resolve", $"Package '{packageId}': no safe version found in configured feeds.");
            return new VersionResolutionResult(false, null, "No safe version found in configured feeds.");
        }

        var filteredCandidates = safeCandidates;

        if (!allowMajor)
        {
            var sameMajorCandidates = filteredCandidates
                .Where(v => v.Major == maxCurrentVersion.Major)
                .ToList();

            if (sameMajorCandidates.Count == 0)
            {
                var nextMajorSafe = filteredCandidates.FirstOrDefault(v => v.Major > maxCurrentVersion.Major);
                var majorInfo = nextMajorSafe != null ? $" (found in {nextMajorSafe.Major}.x)" : "";
                _logger.Debug("Resolve", $"Package '{packageId}': fix exists in next major version{majorInfo}, but --allow-major was not specified.");
                return new VersionResolutionResult(
                    false,
                    null,
                    $"Fix exists in next major version{majorInfo}, but --allow-major was not specified.");
            }

            filteredCandidates = sameMajorCandidates;
        }

        if (isFrameworkPackage && minTfmMajor.HasValue && maxCurrentVersion.Major <= minTfmMajor.Value)
        {
            var tfmCompatibleCandidates = filteredCandidates
                .Where(v => v.Major <= minTfmMajor.Value)
                .ToList();

            if (tfmCompatibleCandidates.Count == 0)
            {
                var higherTfmVer = filteredCandidates.FirstOrDefault();
                _logger.Debug("Resolve", $"Package '{packageId}': fix ({higherTfmVer}) exceeds target framework version limit (net{minTfmMajor.Value}.0).");
                return new VersionResolutionResult(
                    false,
                    null,
                    $"Fix ({higherTfmVer}) exceeds target framework version limit (net{minTfmMajor.Value}.0) for {packageId}.");
            }

            filteredCandidates = tfmCompatibleCandidates;
        }

        var chosenSafeVersion = filteredCandidates.First();
        _logger.Debug("Resolve", $"Package '{packageId}': selected safe version '{chosenSafeVersion}'.");
        return new VersionResolutionResult(true, chosenSafeVersion, null);
    }

    public static bool IsFrameworkAlignedPackage(string packageId)
    {
        return packageId.StartsWith("Microsoft.AspNetCore.", StringComparison.OrdinalIgnoreCase) ||
               packageId.StartsWith("Microsoft.Extensions.", StringComparison.OrdinalIgnoreCase) ||
               packageId.StartsWith("Microsoft.EntityFrameworkCore.", StringComparison.OrdinalIgnoreCase) ||
               packageId.StartsWith("Microsoft.NETCore.App.", StringComparison.OrdinalIgnoreCase) ||
               packageId.StartsWith("System.Security.Cryptography.", StringComparison.OrdinalIgnoreCase) ||
               packageId.Equals("System.Text.Json", StringComparison.OrdinalIgnoreCase) ||
               packageId.Equals("System.Text.Encodings.Web", StringComparison.OrdinalIgnoreCase) ||
               packageId.Equals("System.IO.Pipelines", StringComparison.OrdinalIgnoreCase);
    }

    public static int? GetMinTfmMajor(IEnumerable<VulnerablePackageOccurrence> occurrences)
    {
        int? minMajor = null;
        foreach (var occ in occurrences)
        {
            if (string.IsNullOrWhiteSpace(occ.Framework)) continue;

            try
            {
                var tfm = NuGetFramework.ParseFolder(occ.Framework);
                if (tfm.Framework.Equals(".NETCoreApp", StringComparison.OrdinalIgnoreCase) && tfm.Version.Major >= 5)
                {
                    if (!minMajor.HasValue || tfm.Version.Major < minMajor.Value)
                    {
                        minMajor = tfm.Version.Major;
                    }
                }
            }
            catch
            {
            }
        }
        return minMajor;
    }
}
