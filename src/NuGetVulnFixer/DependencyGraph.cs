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
    NuGetVersion CurrentVersion,
    string? DeclaringProjectPath = null);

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

        var libMap = target.Libraries
            .Where(l => !string.IsNullOrEmpty(l.Name))
            .GroupBy(l => l.Name!, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        // If transitivePackageId is not in target libraries, this project doesn't reference it
        if (!libMap.ContainsKey(transitivePackageId))
        {
            return Array.Empty<DirectParentInfo>();
        }

        var tfmSpec = lockFile.PackageSpec?.TargetFrameworks?.FirstOrDefault(f =>
            string.Equals(f.TargetAlias, framework, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(f.FrameworkName?.GetShortFolderName(), framework, StringComparison.OrdinalIgnoreCase));

        // Map candidate entry point package ID -> declaring project path
        var entryPoints = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);

        // 1. Direct PackageReference of the current project
        if (tfmSpec?.Dependencies != null)
        {
            foreach (var dep in tfmSpec.Dependencies)
            {
                if (libMap.ContainsKey(dep.Name))
                {
                    entryPoints[dep.Name] = projectPath;
                }
            }
        }

        // 2. Direct PackageReference brought via ProjectReference (type: "project")
        var projectLibraries = target.Libraries
            .Where(l => string.Equals(l.Type, "project", StringComparison.OrdinalIgnoreCase))
            .ToList();

        var projPathMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (lockFile.PackageSpec?.RestoreMetadata?.TargetFrameworks != null)
        {
            var rMetaTfm = lockFile.PackageSpec.RestoreMetadata.TargetFrameworks.FirstOrDefault(f =>
                string.Equals(f.TargetAlias, framework, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(f.FrameworkName?.GetShortFolderName(), framework, StringComparison.OrdinalIgnoreCase));

            if (rMetaTfm?.ProjectReferences != null)
            {
                foreach (var pr in rMetaTfm.ProjectReferences)
                {
                    if (!string.IsNullOrEmpty(pr.ProjectPath))
                    {
                        var fullPath = Path.IsPathRooted(pr.ProjectPath)
                            ? pr.ProjectPath
                            : Path.GetFullPath(Path.Combine(projectDir, pr.ProjectPath));
                        var prName = Path.GetFileNameWithoutExtension(fullPath);
                        projPathMap[prName] = fullPath;
                    }
                }
            }
        }

        foreach (var projLib in projectLibraries)
        {
            string? declaringProj = null;
            if (projLib.Name != null && projPathMap.TryGetValue(projLib.Name, out var pPath))
            {
                declaringProj = pPath;
            }

            foreach (var dep in projLib.Dependencies)
            {
                if (string.IsNullOrEmpty(dep.Id)) continue;
                if (libMap.TryGetValue(dep.Id, out var depLib) &&
                    string.Equals(depLib.Type, "package", StringComparison.OrdinalIgnoreCase))
                {
                    if (!entryPoints.ContainsKey(dep.Id))
                    {
                        entryPoints[dep.Id] = declaringProj;
                    }
                }
            }
        }

        // 3. CPM Directory.Packages.props packages
        var cpm = DetectCpm(projectPath);
        if (cpm.IsCpm && cpm.DirectoryPackagesPropsPath != null && File.Exists(cpm.DirectoryPackagesPropsPath))
        {
            try
            {
                var cpmDoc = XDocument.Load(cpm.DirectoryPackagesPropsPath);
                var cpmPackages = cpmDoc.Descendants()
                    .Where(e => e.Name.LocalName.Equals("PackageVersion", StringComparison.OrdinalIgnoreCase) ||
                                e.Name.LocalName.Equals("GlobalPackageReference", StringComparison.OrdinalIgnoreCase) ||
                                e.Name.LocalName.Equals("PackageReference", StringComparison.OrdinalIgnoreCase))
                    .Select(e => e.Attribute("Include")?.Value ?? e.Attribute("Update")?.Value)
                    .Where(id => !string.IsNullOrEmpty(id));

                foreach (var id in cpmPackages)
                {
                    if (id != null && libMap.TryGetValue(id, out var lib) &&
                        string.Equals(lib.Type, "package", StringComparison.OrdinalIgnoreCase))
                    {
                        if (!entryPoints.ContainsKey(id))
                        {
                            entryPoints[id] = projectPath;
                        }
                    }
                }
            }
            catch
            {
                // ignore XML parse issues in props
            }
        }

        // 4. Any package in target.Libraries that has NO incoming dependencies from other packages (root entry points)
        var packagesWithIncomingEdges = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var lib in target.Libraries)
        {
            if (!string.Equals(lib.Type, "package", StringComparison.OrdinalIgnoreCase)) continue;
            foreach (var dep in lib.Dependencies)
            {
                if (!string.IsNullOrEmpty(dep.Id))
                {
                    packagesWithIncomingEdges.Add(dep.Id);
                }
            }
        }

        foreach (var lib in target.Libraries)
        {
            if (string.IsNullOrEmpty(lib.Name)) continue;
            if (!string.Equals(lib.Type, "package", StringComparison.OrdinalIgnoreCase)) continue;

            if (!packagesWithIncomingEdges.Contains(lib.Name))
            {
                if (!entryPoints.ContainsKey(lib.Name))
                {
                    entryPoints[lib.Name] = projectPath;
                }
            }
        }

        // 5. Fallback if still empty: all packages
        if (entryPoints.Count == 0)
        {
            foreach (var lib in target.Libraries)
            {
                if (lib.Name == null) continue;
                if (string.Equals(lib.Type, "project", StringComparison.OrdinalIgnoreCase)) continue;
                entryPoints[lib.Name] = projectPath;
            }
        }

        var parents = new List<DirectParentInfo>();

        foreach (var (entryPackageId, declaringProj) in entryPoints)
        {
            if (entryPackageId.Equals(transitivePackageId, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (!libMap.TryGetValue(entryPackageId, out var directLib) || directLib.Version == null)
            {
                continue;
            }

            var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { entryPackageId };
            var queue = new Queue<string>();
            queue.Enqueue(entryPackageId);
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
                parents.Add(new DirectParentInfo(directLib.Name!, directLib.Version, declaringProj));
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
        bool allowMajor = false,
        CancellationToken cancellationToken = default)
    {
        var allVersions = await packageClient.GetPackageVersionsAsync(parentId, cancellationToken);
        var candidates = allVersions
            .Where(v => !v.IsPrerelease && (allowMajor || v.Major == currentParentVersion.Major) && v > currentParentVersion)
            .OrderBy(v => v)
            .ToList();

        if (candidates.Count == 0)
        {
            var majorScope = allowMajor ? "" : $" within major version {currentParentVersion.Major}";
            return (null, $"No newer versions of direct parent '{parentId}' found{majorScope}.");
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
                matchedGroup = groups.FirstOrDefault(g => g.TargetFramework.IsAny || DefaultCompatibilityProvider.Instance.IsCompatible(targetFramework, g.TargetFramework));
            }
            else
            {
                matchedGroup = groups.FirstOrDefault();
            }

            if (matchedGroup == null) continue;

            var dep = matchedGroup.Packages.FirstOrDefault(p => p.Id.Equals(transitivePackageId, StringComparison.OrdinalIgnoreCase));
            if (dep != null)
            {
                if (dep.VersionRange.MinVersion != null && dep.VersionRange.MinVersion >= safeTransitiveVersion)
                {
                    return (candidate, null);
                }
            }
        }

        return (null, $"None of the versions of '{parentId}' within major version {currentParentVersion.Major} specify a dependency on '{transitivePackageId}' >= {safeTransitiveVersion}.");
    }
}
