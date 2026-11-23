using NuGet.Packaging;
using NuGet.Packaging.Core;
using NuGet.Versioning;
using Xunit;

namespace NuGetVulnFixer.Tests;

public class DependencyGraphTests
{
    [Fact]
    public async Task FindCompatibleParentUpdateAsync_WhenParentMinVersionIsLowerThanSafe_RejectsCandidate()
    {
        var client = new TestNuGetPackageClient();
        // Candidate parent version 1.1.0 exists
        client.PackageVersions["ParentPkg"] = new List<NuGetVersion>
        {
            NuGetVersion.Parse("1.0.0"),
            NuGetVersion.Parse("1.1.0")
        };
        // But parent 1.1.0 still only requires TransitivePkg >= 1.0.0
        client.DependencyGroups[( "ParentPkg", NuGetVersion.Parse("1.1.0") )] = new List<PackageDependencyGroup>
        {
            new PackageDependencyGroup(
                NuGet.Frameworks.NuGetFramework.ParseFolder("net8.0"),
                new[] { new PackageDependency("TransitivePkg", VersionRange.Parse("[1.0.0, )")) })
        };

        var depGraph = new DependencyGraph(client);
        var (candidate, reason) = await depGraph.FindCompatibleParentUpdateAsync(
            "ParentPkg",
            NuGetVersion.Parse("1.0.0"),
            "TransitivePkg",
            NuGetVersion.Parse("1.0.5"), // safe version is 1.0.5
            "net8.0");

        // Must NOT pick 1.1.0 because 1.1.0 only requires TransitivePkg >= 1.0.0!
        Assert.Null(candidate);
        Assert.NotNull(reason);
        Assert.Contains(">= 1.0.5", reason);
    }

    [Fact]
    public async Task FindCompatibleParentUpdateAsync_WhenParentMinVersionIsSafe_AcceptsCandidate()
    {
        var client = new TestNuGetPackageClient();
        client.PackageVersions["ParentPkg"] = new List<NuGetVersion>
        {
            NuGetVersion.Parse("1.0.0"),
            NuGetVersion.Parse("1.2.0")
        };
        // Parent 1.2.0 requires TransitivePkg >= 1.0.5
        client.DependencyGroups[( "ParentPkg", NuGetVersion.Parse("1.2.0") )] = new List<PackageDependencyGroup>
        {
            new PackageDependencyGroup(
                NuGet.Frameworks.NuGetFramework.ParseFolder("net8.0"),
                new[] { new PackageDependency("TransitivePkg", VersionRange.Parse("[1.0.5, )")) })
        };

        var depGraph = new DependencyGraph(client);
        var (candidate, reason) = await depGraph.FindCompatibleParentUpdateAsync(
            "ParentPkg",
            NuGetVersion.Parse("1.0.0"),
            "TransitivePkg",
            NuGetVersion.Parse("1.0.5"),
            "net8.0");

        Assert.Equal(NuGetVersion.Parse("1.2.0"), candidate);
        Assert.Null(reason);
    }
}
