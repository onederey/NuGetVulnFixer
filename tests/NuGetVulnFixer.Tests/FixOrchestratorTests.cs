using NuGet.Versioning;
using Xunit;

namespace NuGetVulnFixer.Tests;

public class TestDotnetRunner : IDotnetRunner
{
    private readonly Queue<Func<string, ProcessResult>> _responses = new();

    public void Enqueue(Func<string, ProcessResult> handler) => _responses.Enqueue(handler);

    public void EnqueueSuccess() => Enqueue(_ => new ProcessResult(0, "OK", ""));

    public void EnqueueFailure(string stderr) => Enqueue(_ => new ProcessResult(1, "", stderr));

    public Task<ProcessResult> RunAsync(string workingDirectory, string arguments, CancellationToken cancellationToken = default)
    {
        if (_responses.Count > 0)
        {
            var handler = _responses.Dequeue();
            return Task.FromResult(handler(arguments));
        }
        return Task.FromResult(new ProcessResult(0, "Default OK", ""));
    }
}

public class FixOrchestratorTests
{
    [Fact]
    public async Task Attempt1FailsOnTests_RollsBack_AndAttempt2CpmPinSucceeds_WithFallbackReason()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "FixOrchTest_" + Guid.NewGuid().ToString("N"));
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
                "    <PackageVersion Include=\"ParentPkg\" Version=\"1.0.0\" />",
                "  </ItemGroup>",
                "</Project>"
            });
            File.WriteAllText(propsPath, initialProps);

            var projPath = Path.Combine(tempDir, "App.csproj");
            File.WriteAllText(projPath, "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><PackageReference Include=\"ParentPkg\" /></ItemGroup></Project>");

            var assetsJson = @"{
  ""version"": 3,
  ""targets"": {
    ""net8.0"": {
      ""ParentPkg/1.0.0"": {
        ""type"": ""package"",
        ""dependencies"": {
          ""TransitivePkg"": ""1.0.0""
        }
      },
      ""TransitivePkg/1.0.0"": {
        ""type"": ""package""
      }
    }
  },
  ""libraries"": {
    ""ParentPkg/1.0.0"": {
      ""type"": ""package""
    },
    ""TransitivePkg/1.0.0"": {
      ""type"": ""package""
    }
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
          ""ParentPkg"": {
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
            // 1. Preflight restore
            runner.EnqueueSuccess();
            // 2. Preflight build
            runner.EnqueueSuccess();

            // 3. Attempt 1 (ParentUpdate):
            // 3a. restore
            runner.EnqueueSuccess();
            // 3b. build
            runner.EnqueueSuccess();
            // 3c. test -> FAILS!
            runner.EnqueueFailure("error: Test 'TestFoo' failed with assertion error");

            // 4. Attempt 2 (CpmPin fallback):
            // 4a. restore
            runner.EnqueueSuccess();
            // 4b. build
            runner.EnqueueSuccess();
            // 4c. test -> SUCCEEDS!
            runner.EnqueueSuccess();

            var pkgClient = new TestNuGetPackageClient();
            pkgClient.PackageVersions["TransitivePkg"] = new List<NuGetVersion>
            {
                NuGetVersion.Parse("1.0.0"),
                NuGetVersion.Parse("1.0.5")
            };
            pkgClient.PackageVersions["ParentPkg"] = new List<NuGetVersion>
            {
                NuGetVersion.Parse("1.0.0"),
                NuGetVersion.Parse("1.1.0")
            };
            pkgClient.DependencyGroups[( "ParentPkg", NuGetVersion.Parse("1.1.0") )] = new List<NuGet.Packaging.PackageDependencyGroup>
            {
                new NuGet.Packaging.PackageDependencyGroup(
                    NuGet.Frameworks.NuGetFramework.ParseFolder("net8.0"),
                    new[] { new NuGet.Packaging.Core.PackageDependency("TransitivePkg", VersionRange.Parse("[1.0.5, )")) })
            };

            var scannerRunner = new TestDotnetRunner();
            // Initial scan: TransitivePkg 1.0.0 is vulnerable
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
                                        ""id"": ""TransitivePkg"",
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
            // Post Attempt 2 scan: vulnerability resolved
            scannerRunner.Enqueue(_ => new ProcessResult(0, "{\"projects\":[]}", ""));

            var scanner = new VulnerabilityScanner(scannerRunner);
            var resolver = new NuGetVersionResolver(pkgClient);
            var depGraph = new DependencyGraph(pkgClient);
            var xmlPatcher = new XmlProjectPatcher();

            var orchestrator = new FixOrchestrator(runner, scanner, resolver, depGraph, xmlPatcher);
            var options = new CliOptions(slnPath, DryRun: false, SkipTests: false);

            var summary = await orchestrator.RunAsync(options);

            Assert.Single(summary.Results);
            var result = summary.Results[0];
            Assert.Equal("TransitivePkg", result.PackageId);
            Assert.Equal(FixStatus.Fixed, result.Status);
            Assert.Equal(FixStrategy.CpmPin, result.Strategy);
            Assert.NotNull(result.FallbackReason);
            Assert.Contains("TestFoo", result.FallbackReason);
            Assert.Contains("failed", result.FallbackReason);

            // Verify Directory.Packages.props has CentralPackageTransitivePinningEnabled and PackageVersion
            var finalProps = File.ReadAllText(propsPath);
            Assert.Contains("<CentralPackageTransitivePinningEnabled>true</CentralPackageTransitivePinningEnabled>", finalProps);
            Assert.Contains("<PackageVersion Include=\"TransitivePkg\" Version=\"1.0.5\" />", finalProps);
            // Verify ParentPkg in Directory.Packages.props was rolled back to 1.0.0
            Assert.Contains("<PackageVersion Include=\"ParentPkg\" Version=\"1.0.0\" />", finalProps);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task BothAttemptsFail_RollsBackFiles_RecordsFailed_AndContinuesToNextPackage()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "FixOrchTest2_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        try
        {
            var slnPath = Path.Combine(tempDir, "Test.sln");
            File.WriteAllText(slnPath, "");

            var projPath = Path.Combine(tempDir, "App.csproj");
            var originalProjContent = "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><PackageReference Include=\"PkgA\" Version=\"1.0.0\" /><PackageReference Include=\"PkgB\" Version=\"2.0.0\" /></ItemGroup></Project>";
            File.WriteAllText(projPath, originalProjContent);

            var runner = new TestDotnetRunner();
            // Preflight restore and build
            runner.EnqueueSuccess();
            runner.EnqueueSuccess();

            // PkgA:
            // Attempt 1 (DirectUpdate): build fails with NU1107
            runner.EnqueueSuccess(); // restore
            runner.EnqueueFailure("error NU1107: Version conflict detected for PkgA");
            // Attempt 2 (Pin): build fails with CS0246
            runner.EnqueueSuccess(); // restore
            runner.EnqueueFailure("error CS0246: The type or namespace 'PkgA' could not be found");

            // PkgB:
            // Attempt 1 (DirectUpdate): restore, build, test succeed!
            runner.EnqueueSuccess(); // restore
            runner.EnqueueSuccess(); // build
            runner.EnqueueSuccess(); // test

            var pkgClient = new TestNuGetPackageClient();
            pkgClient.PackageVersions["PkgA"] = new List<NuGetVersion> { NuGetVersion.Parse("1.0.0"), NuGetVersion.Parse("1.0.5") };
            pkgClient.PackageVersions["PkgB"] = new List<NuGetVersion> { NuGetVersion.Parse("2.0.0"), NuGetVersion.Parse("2.1.0") };

            var scannerRunner = new TestDotnetRunner();
            // Initial scan: both PkgA and PkgB are vulnerable
            var initialJson = @"
            {
                ""projects"": [
                    {
                        ""path"": """ + projPath.Replace('\\', '/') + @""",
                        ""frameworks"": [
                            {
                                ""framework"": ""net8.0"",
                                ""topLevelPackages"": [
                                    {
                                        ""id"": ""PkgA"",
                                        ""resolvedVersion"": ""1.0.0"",
                                        ""vulnerabilities"": [ { ""severity"": ""High"", ""advisoryurl"": ""http://a"" } ]
                                    },
                                    {
                                        ""id"": ""PkgB"",
                                        ""resolvedVersion"": ""2.0.0"",
                                        ""vulnerabilities"": [ { ""severity"": ""Low"", ""advisoryurl"": ""http://b"" } ]
                                    }
                                ]
                            }
                        ]
                    }
                ]
            }";
            scannerRunner.Enqueue(_ => new ProcessResult(0, initialJson, ""));
            // Post PkgB scan: no vulnerable packages
            scannerRunner.Enqueue(_ => new ProcessResult(0, "{\"projects\":[]}", ""));

            var scanner = new VulnerabilityScanner(scannerRunner);
            var resolver = new NuGetVersionResolver(pkgClient);
            var depGraph = new DependencyGraph(pkgClient);
            var xmlPatcher = new XmlProjectPatcher();

            var orchestrator = new FixOrchestrator(runner, scanner, resolver, depGraph, xmlPatcher);
            var options = new CliOptions(slnPath, DryRun: false, SkipTests: false);

            var summary = await orchestrator.RunAsync(options);

            Assert.Equal(2, summary.Results.Count);

            var pkgAResult = summary.Results[0];
            Assert.Equal("PkgA", pkgAResult.PackageId);
            Assert.Equal(FixStatus.Failed, pkgAResult.Status);
            Assert.Contains("NU1107", pkgAResult.Attempt1FailureReason);
            Assert.Contains("CS0246", pkgAResult.Attempt2FailureReason);

            var pkgBResult = summary.Results[1];
            Assert.Equal("PkgB", pkgBResult.PackageId);
            Assert.Equal(FixStatus.Fixed, pkgBResult.Status);
            Assert.Equal(FixStrategy.DirectUpdate, pkgBResult.Strategy);

            // Ensure PkgA was rolled back and PkgB was updated
            var finalProjContent = File.ReadAllText(projPath);
            Assert.Contains("Version=\"1.0.0\"", finalProjContent); // PkgA rolled back
            Assert.Contains("Version=\"2.1.0\"", finalProjContent); // PkgB updated
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }
}
