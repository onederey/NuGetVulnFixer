using NuGet.Packaging;
using NuGet.Protocol;
using NuGet.Protocol.Core.Types;
using NuGet.Versioning;
using Xunit;

namespace NuGetVulnFixer.Tests;

public class TestNuGetPackageClient : INuGetPackageClient
{
    public Dictionary<string, List<VersionRange>> VulnerabilityRanges { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, List<NuGetVersion>> PackageVersions { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<(string, NuGetVersion), List<PackageDependencyGroup>> DependencyGroups { get; } = new();

    public Task<IReadOnlyList<VersionRange>> GetVulnerabilityRangesAsync(string packageId, CancellationToken cancellationToken = default)
    {
        if (VulnerabilityRanges.TryGetValue(packageId, out var ranges))
        {
            return Task.FromResult<IReadOnlyList<VersionRange>>(ranges);
        }
        return Task.FromResult<IReadOnlyList<VersionRange>>(Array.Empty<VersionRange>());
    }

    public Task<IReadOnlyList<NuGetVersion>> GetPackageVersionsAsync(string packageId, CancellationToken cancellationToken = default)
    {
        if (PackageVersions.TryGetValue(packageId, out var versions))
        {
            return Task.FromResult<IReadOnlyList<NuGetVersion>>(versions);
        }
        return Task.FromResult<IReadOnlyList<NuGetVersion>>(Array.Empty<NuGetVersion>());
    }

    public Task<IReadOnlyList<PackageDependencyGroup>> GetPackageDependencyGroupsAsync(string packageId, NuGetVersion version, CancellationToken cancellationToken = default)
    {
        if (DependencyGroups.TryGetValue((packageId, version), out var groups))
        {
            return Task.FromResult<IReadOnlyList<PackageDependencyGroup>>(groups);
        }
        return Task.FromResult<IReadOnlyList<PackageDependencyGroup>>(Array.Empty<PackageDependencyGroup>());
    }
}

public class NuGetVersionResolverTests
{
    [Fact]
    public async Task MultipleCves_PicksMinimalSafeVersionOutsideAllRanges()
    {
        var client = new TestNuGetPackageClient();
        client.VulnerabilityRanges["MyPackage"] = new List<VersionRange>
        {
            VersionRange.Parse("[1.0.0, 1.2.0)"),
            VersionRange.Parse("[1.2.2, 1.2.5]")
        };
        client.PackageVersions["MyPackage"] = new List<NuGetVersion>
        {
            NuGetVersion.Parse("1.0.0"),
            NuGetVersion.Parse("1.1.0"),
            NuGetVersion.Parse("1.2.0"), // Safe (outside [1.0.0, 1.2.0) and outside [1.2.2, 1.2.5])
            NuGetVersion.Parse("1.2.3"), // Vulnerable under range 2
            NuGetVersion.Parse("1.2.6")  // Also safe, but higher
        };

        var group = new VulnerablePackageGroup(
            "MyPackage",
            NuGetVersion.Parse("1.0.0"),
            HasDirect: true,
            Occurrences: new[]
            {
                new VulnerablePackageOccurrence("Proj.csproj", "net8.0", "1.0.0", true, Array.Empty<VulnerabilityAdvisory>())
            },
            AllAdvisories: Array.Empty<VulnerabilityAdvisory>());

        var resolver = new NuGetVersionResolver(client);
        var result = await resolver.ResolveSafeVersionAsync(group, allowMajor: false);

        Assert.True(result.IsSafeFound);
        Assert.Equal(NuGetVersion.Parse("1.2.0"), result.SafeVersion);
    }

    [Fact]
    public async Task PrereleaseVersions_AreFilteredOut()
    {
        var client = new TestNuGetPackageClient();
        client.VulnerabilityRanges["MyPackage"] = new List<VersionRange>
        {
            VersionRange.Parse("[1.0.0, 1.2.0)")
        };
        client.PackageVersions["MyPackage"] = new List<NuGetVersion>
        {
            NuGetVersion.Parse("1.1.0"),
            NuGetVersion.Parse("1.2.0-preview.1"),
            NuGetVersion.Parse("1.2.0-rc.1"),
            NuGetVersion.Parse("1.2.1")
        };

        var group = new VulnerablePackageGroup(
            "MyPackage",
            NuGetVersion.Parse("1.1.0"),
            HasDirect: true,
            Occurrences: new[]
            {
                new VulnerablePackageOccurrence("Proj.csproj", "net8.0", "1.1.0", true, Array.Empty<VulnerabilityAdvisory>())
            },
            AllAdvisories: Array.Empty<VulnerabilityAdvisory>());

        var resolver = new NuGetVersionResolver(client);
        var result = await resolver.ResolveSafeVersionAsync(group, allowMajor: false);

        Assert.True(result.IsSafeFound);
        Assert.Equal(NuGetVersion.Parse("1.2.1"), result.SafeVersion);
    }

    [Fact]
    public async Task OnlyPrereleaseSafe_ReturnsNoCompatibleFixWithClearReason()
    {
        var client = new TestNuGetPackageClient();
        client.VulnerabilityRanges["MyPackage"] = new List<VersionRange>
        {
            VersionRange.Parse("[1.0.0, 1.2.0)")
        };
        client.PackageVersions["MyPackage"] = new List<NuGetVersion>
        {
            NuGetVersion.Parse("1.1.0"),
            NuGetVersion.Parse("1.2.1-preview.1")
        };

        var group = new VulnerablePackageGroup(
            "MyPackage",
            NuGetVersion.Parse("1.1.0"),
            HasDirect: true,
            Occurrences: new[]
            {
                new VulnerablePackageOccurrence("Proj.csproj", "net8.0", "1.1.0", true, Array.Empty<VulnerabilityAdvisory>())
            },
            AllAdvisories: Array.Empty<VulnerabilityAdvisory>());

        var resolver = new NuGetVersionResolver(client);
        var result = await resolver.ResolveSafeVersionAsync(group, allowMajor: false);

        Assert.False(result.IsSafeFound);
        Assert.Contains("prerelease", result.SkipReason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task MajorVersionConstraint_WithoutAllowMajor_RejectsHigherMajor()
    {
        var client = new TestNuGetPackageClient();
        client.VulnerabilityRanges["ThirdParty"] = new List<VersionRange>
        {
            VersionRange.Parse("[1.0.0, 1.9.9]")
        };
        client.PackageVersions["ThirdParty"] = new List<NuGetVersion>
        {
            NuGetVersion.Parse("1.5.0"),
            NuGetVersion.Parse("2.0.0")
        };

        var group = new VulnerablePackageGroup(
            "ThirdParty",
            NuGetVersion.Parse("1.5.0"),
            HasDirect: true,
            Occurrences: new[]
            {
                new VulnerablePackageOccurrence("Proj.csproj", "net8.0", "1.5.0", true, Array.Empty<VulnerabilityAdvisory>())
            },
            AllAdvisories: Array.Empty<VulnerabilityAdvisory>());

        var resolver = new NuGetVersionResolver(client);
        var disallowResult = await resolver.ResolveSafeVersionAsync(group, allowMajor: false);
        Assert.False(disallowResult.IsSafeFound);
        Assert.Contains("--allow-major", disallowResult.SkipReason, StringComparison.OrdinalIgnoreCase);

        var allowResult = await resolver.ResolveSafeVersionAsync(group, allowMajor: true);
        Assert.True(allowResult.IsSafeFound);
        Assert.Equal(NuGetVersion.Parse("2.0.0"), allowResult.SafeVersion);
    }

    [Fact]
    public async Task MicrosoftAndSystemPackages_RespectTfmUpperLimit()
    {
        var client = new TestNuGetPackageClient();
        client.VulnerabilityRanges["System.Security.Cryptography.Pkcs"] = new List<VersionRange>
        {
            VersionRange.Parse("[8.0.0, 8.0.1]")
        };
        client.PackageVersions["System.Security.Cryptography.Pkcs"] = new List<NuGetVersion>
        {
            NuGetVersion.Parse("8.0.0"),
            NuGetVersion.Parse("8.0.1"),
            NuGetVersion.Parse("8.0.2"),
            NuGetVersion.Parse("9.0.0"),
            NuGetVersion.Parse("10.0.0")
        };

        var group = new VulnerablePackageGroup(
            "System.Security.Cryptography.Pkcs",
            NuGetVersion.Parse("8.0.1"),
            HasDirect: true,
            Occurrences: new[]
            {
                new VulnerablePackageOccurrence("App.csproj", "net8.0", "8.0.1", true, Array.Empty<VulnerabilityAdvisory>()),
                new VulnerablePackageOccurrence("Lib.csproj", "net9.0", "8.0.1", true, Array.Empty<VulnerabilityAdvisory>())
            },
            AllAdvisories: Array.Empty<VulnerabilityAdvisory>());

        var resolver = new NuGetVersionResolver(client);

        // Even with allowMajor: true, it must not jump to 9.0 or 10.0 because min TFM is net8.0
        var result = await resolver.ResolveSafeVersionAsync(group, allowMajor: true);
        Assert.True(result.IsSafeFound);
        Assert.Equal(NuGetVersion.Parse("8.0.2"), result.SafeVersion);
    }

    [Fact]
    public async Task MicrosoftPackage_WhenSafeVersionExceedsTfm_ReturnsDescriptiveFailure()
    {
        var client = new TestNuGetPackageClient();
        client.VulnerabilityRanges["Microsoft.Extensions.Caching.Memory"] = new List<VersionRange>
        {
            VersionRange.Parse("[8.0.0, 8.9.9]")
        };
        client.PackageVersions["Microsoft.Extensions.Caching.Memory"] = new List<NuGetVersion>
        {
            NuGetVersion.Parse("8.0.0"),
            NuGetVersion.Parse("8.0.1"),
            NuGetVersion.Parse("9.0.0")
        };

        var group = new VulnerablePackageGroup(
            "Microsoft.Extensions.Caching.Memory",
            NuGetVersion.Parse("8.0.1"),
            HasDirect: true,
            Occurrences: new[]
            {
                new VulnerablePackageOccurrence("App.csproj", "net8.0", "8.0.1", true, Array.Empty<VulnerabilityAdvisory>())
            },
            AllAdvisories: Array.Empty<VulnerabilityAdvisory>());

        var resolver = new NuGetVersionResolver(client);
        var result = await resolver.ResolveSafeVersionAsync(group, allowMajor: true);

        Assert.False(result.IsSafeFound);
        Assert.Contains("target framework version limit", result.SkipReason, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("net8.0", result.SkipReason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task IndependentMicrosoftPackages_LikeTestSdk_AreNotBlockedByTfm()
    {
        var client = new TestNuGetPackageClient();
        client.VulnerabilityRanges["Microsoft.NET.Test.Sdk"] = new List<VersionRange>
        {
            VersionRange.Parse("[17.0.0, 17.5.0]")
        };
        client.PackageVersions["Microsoft.NET.Test.Sdk"] = new List<NuGetVersion>
        {
            NuGetVersion.Parse("17.5.0"),
            NuGetVersion.Parse("17.6.0")
        };

        var group = new VulnerablePackageGroup(
            "Microsoft.NET.Test.Sdk",
            NuGetVersion.Parse("17.5.0"),
            HasDirect: true,
            Occurrences: new[]
            {
                new VulnerablePackageOccurrence("App.csproj", "net8.0", "17.5.0", true, Array.Empty<VulnerabilityAdvisory>())
            },
            AllAdvisories: Array.Empty<VulnerabilityAdvisory>());

        var resolver = new NuGetVersionResolver(client);
        var result = await resolver.ResolveSafeVersionAsync(group, allowMajor: false);

        Assert.True(result.IsSafeFound);
        Assert.Equal(NuGetVersion.Parse("17.6.0"), result.SafeVersion);
    }
}
