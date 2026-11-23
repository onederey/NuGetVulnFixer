using System.Xml.Linq;
using NuGet.Frameworks;
using NuGet.Packaging;
using NuGet.ProjectModel;
using NuGet.Versioning;

namespace NuGetVulnFixer;

public sealed record CpmProjectInfo(
    bool IsCpm,
    string? DirectoryPackagesPropsPath,
    bool HasTransitivePinningEnabled);

public sealed record DirectParentInfo(
    string ParentPackageId,
    NuGetVersion CurrentVersion);

public sealed class DependencyGraph(INuGetPackageClient packageClient)
{
    public CpmProjectInfo DetectCpm(string projectPath)
    {
        var projectDir = Path.GetDirectoryName(projectPath);
        string? currentDir = projectDir;
        string? propsPath = null;

        while (!string.IsNullOrEmpty(currentDir))
        {
            var candidate = Path.Combine(currentDir, "Directory.Packages.props");
            if (File.Exists(candidate))
            {
                propsPath = candidate;
                break;
            }

            var parent = Directory.GetParent(currentDir);
            currentDir = parent?.FullName;
        }

        if (propsPath == null)
        {
            return new CpmProjectInfo(false, null, false);
        }

        try
        {
            var doc = XDocument.Load(propsPath, LoadOptions.PreserveWhitespace);
            var manageCpmElem = doc.Descendants()
                .FirstOrDefault(e => e.Name.LocalName.Equals("ManagePackageVersionsCentrally", StringComparison.OrdinalIgnoreCase));

            bool isCpm = manageCpmElem != null && bool.TryParse(manageCpmElem.Value.Trim(), out var b) && b;

            var pinningElem = doc.Descendants()
                .FirstOrDefault(e => e.Name.LocalName.Equals("CentralPackageTransitivePinningEnabled", StringComparison.OrdinalIgnoreCase));

            bool hasPinning = pinningElem != null && bool.TryParse(pinningElem.Value.Trim(), out var p) && p;

            if (File.Exists(projectPath))
            {
                try
                {
                    var projDoc = XDocument.Load(projectPath, LoadOptions.PreserveWhitespace);
                    var projCpmElem = projDoc.Descendants()
                        .FirstOrDefault(e => e.Name.LocalName.Equals("ManagePackageVersionsCentrally", StringComparison.OrdinalIgnoreCase));
                    if (projCpmElem != null && bool.TryParse(projCpmElem.Value.Trim(), out var projB))
                    {
                        isCpm = projB;
                    }
                }
                catch
                {
                }
            }

            return new CpmProjectInfo(isCpm, propsPath, hasPinning);
        }
        catch
        {
            return new CpmProjectInfo(false, propsPath, false);
        }
    }

    public IReadOnlyList<DirectParentInfo> FindDirectParents(string projectPath, string framework, string transitivePackageId)
    {
        var projectDir = Path.GetDirectoryName(projectPath);
        if (string.IsNullOrEmpty(projectDir)) return Array.Empty<DirectParentInfo>();

        var assetsPath = Path.Combine(projectDir, "obj", "project.assets.json");
        if (!File.Exists(assetsPath)) return Array.Empty<DirectParentInfo>();

        LockFile lockFile;
        try
        {
            var format = new LockFileFormat();
            lockFile = format.Read(assetsPath);
        }
        catch
        {
            return Array.Empty<DirectParentInfo>();
        }

        if (lockFile.Targets == null || lockFile.Targets.Count == 0)
        {
            return Array.Empty<DirectParentInfo>();
        }

        var target = lockFile.Targets.FirstOrDefault(t =>
            string.Equals(t.TargetFramework?.GetShortFolderName(), framework, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(t.TargetFramework?.DotNetFrameworkName, framework, StringComparison.OrdinalIgnoreCase))
            ?? lockFile.Targets.FirstOrDefault();

        if (target == null) return Array.Empty<DirectParentInfo>();

        var directDepNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (lockFile.PackageSpec?.TargetFrameworks != null)
        {
            var tfmSpec = lockFile.PackageSpec.TargetFrameworks.FirstOrDefault(f =>
                string.Equals(f.TargetAlias, framework, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(f.FrameworkName?.GetShortFolderName(), framework, StringComparison.OrdinalIgnoreCase));

            if (tfmSpec?.Dependencies != null)
            {
                foreach (var dep in tfmSpec.Dependencies)
                {
                    directDepNames.Add(dep.Name);
                }
            }
        }

        if (directDepNames.Count == 0)
        {
            foreach (var lib in target.Libraries)
            {
                if (lib.Name == null) continue;
                if (string.Equals(lib.Type, "project", StringComparison.OrdinalIgnoreCase)) continue;
                directDepNames.Add(lib.Name);
            }
        }

        var libMap = target.Libraries
            .Where(l => !string.IsNullOrEmpty(l.Name))
            .GroupBy(l => l.Name!, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        var parents = new List<DirectParentInfo>();

        foreach (var directDepName in directDepNames)
        {
            if (directDepName.Equals(transitivePackageId, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (!libMap.TryGetValue(directDepName, out var directLib) || directLib.Version == null)
            {
                continue;
            }

            var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { directDepName };
            var queue = new Queue<string>();
            queue.Enqueue(directDepName);
            bool pullsTransitive = false;

            while (queue.Count > 0)
            {
                var curr = queue.Dequeue();
                if (!libMap.TryGetValue(curr, out var currLib)) continue;

                foreach (var dep in currLib.Dependencies)
                {
                    if (string.IsNullOrEmpty(dep.Id)) continue;

                    if (dep.Id.Equals(transitivePackageId, StringComparison.OrdinalIgnoreCase))
                    {
                        pullsTransitive = true;
                        break;
                    }

                    if (visited.Add(dep.Id))
                    {
                        queue.Enqueue(dep.Id);
                    }
                }

                if (pullsTransitive) break;
            }

            if (pullsTransitive)
            {
                parents.Add(new DirectParentInfo(directLib.Name!, directLib.Version));
            }
        }

        return parents;
    }

    public async Task<(NuGetVersion? CompatibleVersion, string? Reason)> FindCompatibleParentUpdateAsync(
        string parentId,
        NuGetVersion currentParentVersion,
        string transitivePackageId,
        NuGetVersion safeTransitiveVersion,
        string projectFramework,
        CancellationToken cancellationToken = default)
    {
        var allVersions = await packageClient.GetPackageVersionsAsync(parentId, cancellationToken);
        var candidates = allVersions
            .Where(v => !v.IsPrerelease && v.Major == currentParentVersion.Major && v > currentParentVersion)
            .OrderBy(v => v)
            .ToList();

        if (candidates.Count == 0)
        {
            return (null, $"No newer versions of direct parent '{parentId}' found within major version {currentParentVersion.Major}.");
        }

        NuGetFramework? targetFramework = null;
        try
        {
            targetFramework = NuGetFramework.ParseFolder(projectFramework);
        }
        catch
        {
        }

        foreach (var candidate in candidates)
        {
            var groups = await packageClient.GetPackageDependencyGroupsAsync(parentId, candidate, cancellationToken);
            if (groups.Count == 0) continue;

            PackageDependencyGroup? matchedGroup = null;
            if (targetFramework != null)
            {
                matchedGroup = groups.FirstOrDefault(g => DefaultCompatibilityProvider.Instance.IsCompatible(targetFramework, g.TargetFramework));
            }
            matchedGroup ??= groups.FirstOrDefault();

            if (matchedGroup == null) continue;

            var dep = matchedGroup.Packages.FirstOrDefault(p => p.Id.Equals(transitivePackageId, StringComparison.OrdinalIgnoreCase));
            if (dep != null)
            {
                if (dep.VersionRange.Satisfies(safeTransitiveVersion) ||
                    (dep.VersionRange.MinVersion != null && dep.VersionRange.MinVersion >= safeTransitiveVersion))
                {
                    return (candidate, null);
                }
            }
        }

        return (null, $"None of the versions of '{parentId}' within major version {currentParentVersion.Major} specify a dependency on '{transitivePackageId}' >= {safeTransitiveVersion}.");
    }
}
