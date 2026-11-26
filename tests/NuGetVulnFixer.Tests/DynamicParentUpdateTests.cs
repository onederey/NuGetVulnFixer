using NuGet.Versioning;
using Xunit;

namespace NuGetVulnFixer.Tests;

public class TestOutdatedPackageResolver : IOutdatedPackageResolver
{
    public Dictionary<string, NuGetVersion> OutdatedPackages { get; } = new(StringComparer.OrdinalIgnoreCase);

    public Task<IReadOnlyDictionary<string, NuGetVersion>> GetOutdatedPackagesAsync(
        string slnPath,
        bool allowMajor,
        string configFile = "",
        CancellationToken cancellationToken = default)
    {
        return Task.FromResult<IReadOnlyDictionary<string, NuGetVersion>>(OutdatedPackages);
    }
}

public class DynamicParentUpdateTests
{
    [Fact]
    public async Task ParentPackageUpdate_FromOutdatedFeed_ResolvesTransitiveVulnerabilityWithoutPinning()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "DynParent_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        var objDir = Path.Combine(tempDir, "obj");
        Directory.CreateDirectory(objDir);

        try
        {
            var slnPath = Path.Combine(tempDir, "Test.sln");
            File.WriteAllText(slnPath, "");

            var propsPath = Path.Combine(tempDir, "Directory.Packages.props");
            var initialProps = string.Join("\r\n", new[]
            {
                "<Project>",
                "  <PropertyGroup>",
                "    <ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally>",
                "  </PropertyGroup>",
                "  <ItemGroup>",
                "    <PackageVersion Include=\"MyCompany.BigUtilities\" Version=\"1.0.0\" />",
                "  </ItemGroup>",
                "</Project>"
            });
            File.WriteAllText(propsPath, initialProps);

            var projPath = Path.Combine(tempDir, "App.csproj");
            File.WriteAllText(projPath, "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><PackageReference Include=\"MyCompany.BigUtilities\" /></ItemGroup></Project>");

            // project.assets.json: MyCompany.BigUtilities -> SubLib -> TransitiveVulnLib
            var assetsJson = @"{
  ""version"": 3,
  ""targets"": {
    ""net8.0"": {
      ""MyCompany.BigUtilities/1.0.0"": {
        ""type"": ""package"",
        ""dependencies"": {
          ""SubLib"": ""1.0.0""
        }
      },
      ""SubLib/1.0.0"": {
        ""type"": ""package"",
        ""dependencies"": {
          ""TransitiveVulnLib"": ""1.0.0""
        }
      },
      ""TransitiveVulnLib/1.0.0"": {
        ""type"": ""package""
      }
    }
  },
  ""libraries"": {
    ""MyCompany.BigUtilities/1.0.0"": { ""type"": ""package"" },
    ""SubLib/1.0.0"": { ""type"": ""package"" },
    ""TransitiveVulnLib/1.0.0"": { ""type"": ""package"" }
  },
  ""project"": {
    ""version"": ""1.0.0"",
    ""restore"": {
      ""projectUniqueName"": """ + projPath.Replace('\\', '/') + @""",
      ""projectName"": ""App"",
      ""projectPath"": """ + projPath.Replace('\\', '/') + @"""
    },
    ""frameworks"": {
      ""net8.0"": {
        ""dependencies"": {
          ""MyCompany.BigUtilities"": {
            ""target"": ""Package"",
            ""version"": ""[1.0.0, )""
          }
        }
      }
    }
  }
}";
            File.WriteAllText(Path.Combine(objDir, "project.assets.json"), assetsJson);

            var runner = new TestDotnetRunner();
            // 0. Preflight clean
            runner.EnqueueSuccess();
            // 1. Preflight restore
            runner.EnqueueSuccess();
            // 2. Preflight build
            runner.EnqueueSuccess();

            // 3. Validation of ParentUpdate (restore & build)
            runner.EnqueueSuccess();
            runner.EnqueueSuccess();

            var pkgClient = new TestNuGetPackageClient();
            pkgClient.PackageVersions["TransitiveVulnLib"] = new List<NuGetVersion>
            {
                NuGetVersion.Parse("1.0.0"),
                NuGetVersion.Parse("1.0.5")
            };

            var scannerRunner = new TestDotnetRunner();
            // Initial scan: TransitiveVulnLib 1.0.0 is vulnerable
            var initialScanJson = @"
            {
                ""projects"": [
                    {
                        ""path"": """ + projPath.Replace('\\', '/') + @""",
                        ""frameworks"": [
                            {
                                ""framework"": ""net8.0"",
                                ""transitivePackages"": [
                                    {
                                        ""id"": ""TransitiveVulnLib"",
                                        ""resolvedVersion"": ""1.0.0"",
                                        ""vulnerabilities"": [
                                            {
                                                ""severity"": ""High"",
                                                ""advisoryurl"": ""https://github.com/advisories/GHSA-1234""
                                            }
                                        ]
                                    }
                                ]
                            }
                        ]
                    }
                ]
            }";
            scannerRunner.Enqueue(_ => new ProcessResult(0, initialScanJson, ""));
            // Post-update scan: vulnerability is resolved by new parent package!
            scannerRunner.Enqueue(_ => new ProcessResult(0, "{\"projects\":[]}", ""));

            var outdatedResolver = new TestOutdatedPackageResolver();
            outdatedResolver.OutdatedPackages["MyCompany.BigUtilities"] = NuGetVersion.Parse("1.2.0");

            var scanner = new VulnerabilityScanner(scannerRunner);
            var resolver = new NuGetVersionResolver(pkgClient);
            var depGraph = new DependencyGraph(pkgClient);
            var xmlPatcher = new XmlProjectPatcher();

            var orchestrator = new FixOrchestrator(runner, scanner, resolver, depGraph, xmlPatcher, outdatedResolver);
            var options = new CliOptions(slnPath, DryRun: false, SkipTests: true);

            var summary = await orchestrator.RunAsync(options);

            Assert.Single(summary.Results);
            var result = summary.Results[0];
            Assert.Equal("TransitiveVulnLib", result.PackageId);
            Assert.Equal(FixStatus.Fixed, result.Status);
            Assert.Equal(FixStrategy.ParentUpdate, result.Strategy);
            Assert.Contains("MyCompany.BigUtilities", result.SkipReason);
            Assert.Contains("1.2.0", result.SkipReason);

            // Verify Directory.Packages.props: MyCompany.BigUtilities was updated to 1.2.0
            var finalProps = File.ReadAllText(propsPath);
            Assert.Contains("<PackageVersion Include=\"MyCompany.BigUtilities\" Version=\"1.2.0\" />", finalProps);

            // And TransitiveVulnLib was NOT pinned directly!
            Assert.DoesNotContain("TransitiveVulnLib", finalProps);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true);
        }
    }
}
