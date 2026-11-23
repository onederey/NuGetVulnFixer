using NuGet.Versioning;
using Xunit;

namespace NuGetVulnFixer.Tests;

public class OutdatedPackageResolverTests
{
    [Fact]
    public void ParseOutdatedJson_ValidOutput_ParsesPackagesAndPicksLatestVersion()
    {
        var json = @"{
  ""version"": 1,
  ""parameters"": ""--outdated --highest-minor"",
  ""projects"": [
    {
      ""path"": ""C:/repos/App/src/App/App.csproj"",
      ""frameworks"": [
        {
          ""framework"": ""net8.0"",
          ""topLevelPackages"": [
            {
              ""id"": ""MyCompany.Common.Utilities"",
              ""requestedVersion"": ""1.0.0"",
              ""resolvedVersion"": ""1.0.0"",
              ""latestVersion"": ""1.2.5""
            },
            {
              ""id"": ""Newtonsoft.Json"",
              ""requestedVersion"": ""13.0.1"",
              ""resolvedVersion"": ""13.0.1"",
              ""latestVersion"": ""13.0.3""
            }
          ]
        }
      ]
    },
    {
      ""path"": ""C:/repos/App/src/Other/Other.csproj"",
      ""frameworks"": [
        {
          ""framework"": ""net8.0"",
          ""topLevelPackages"": [
            {
              ""id"": ""MyCompany.Common.Utilities"",
              ""requestedVersion"": ""1.0.0"",
              ""resolvedVersion"": ""1.0.0"",
              ""latestVersion"": ""1.2.3""
            }
          ]
        }
      ]
    }
  ]
}";

        var result = DotnetOutdatedPackageResolver.ParseOutdatedJson(json);

        Assert.Equal(2, result.Count);
        Assert.True(result.ContainsKey("MyCompany.Common.Utilities"));
        Assert.Equal(NuGetVersion.Parse("1.2.5"), result["MyCompany.Common.Utilities"]);
        Assert.True(result.ContainsKey("Newtonsoft.Json"));
        Assert.Equal(NuGetVersion.Parse("13.0.3"), result["Newtonsoft.Json"]);
    }

    [Fact]
    public void ParseOutdatedJson_TransitivePackages_ParsesThemCorrectly()
    {
        var json = @"{
  ""version"": 1,
  ""parameters"": ""--outdated --highest-minor --include-transitive"",
  ""projects"": [
    {
      ""path"": ""C:/repos/App/src/App/App.csproj"",
      ""frameworks"": [
        {
          ""framework"": ""net8.0"",
          ""topLevelPackages"": [
            {
              ""id"": ""TopLevelPkg"",
              ""latestVersion"": ""1.1.0""
            }
          ],
          ""transitivePackages"": [
            {
              ""id"": ""TransitivePkg"",
              ""latestVersion"": ""2.3.4""
            }
          ]
        }
      ]
    }
  ]
}";

        var result = DotnetOutdatedPackageResolver.ParseOutdatedJson(json);

        Assert.Equal(2, result.Count);
        Assert.Equal(NuGetVersion.Parse("1.1.0"), result["TopLevelPkg"]);
        Assert.Equal(NuGetVersion.Parse("2.3.4"), result["TransitivePkg"]);
    }

    [Fact]
    public void ParseOutdatedJson_EmptyOrInvalidJson_ReturnsEmptyDictionary()
    {
        var empty = DotnetOutdatedPackageResolver.ParseOutdatedJson("");
        Assert.Empty(empty);

        var noProjects = DotnetOutdatedPackageResolver.ParseOutdatedJson("{\"version\":1}");
        Assert.Empty(noProjects);

        var corrupted = DotnetOutdatedPackageResolver.ParseOutdatedJson("not a json");
        Assert.Empty(corrupted);
    }
}
