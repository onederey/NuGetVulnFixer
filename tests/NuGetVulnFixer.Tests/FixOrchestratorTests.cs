using NuGet.Versioning;
using Xunit;

namespace NuGetVulnFixer.Tests;

public class TestDotnetRunner : IDotnetRunner
{
    private readonly Queue<Func<string, ProcessResult>> _responses = new();
    public List<string> ExecutedCommands { get; } = new();

    public void Enqueue(Func<string, ProcessResult> handler) => _responses.Enqueue(handler);

    public void EnqueueSuccess() => Enqueue(_ => new ProcessResult(0, "OK", ""));

    public void EnqueueFailure(string stderr) => Enqueue(_ => new ProcessResult(1, "", stderr));

    public Task<ProcessResult> RunAsync(string workingDirectory, string arguments, CancellationToken cancellationToken = default)
    {
        ExecutedCommands.Add(arguments);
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
            // 0. Preflight clean
            runner.EnqueueSuccess();
            // 1. Preflight restore
            runner.EnqueueSuccess();
            // 2. Preflight build
            runner.EnqueueSuccess();
            // 3. Preflight test
            runner.EnqueueSuccess();

            // 4. Attempt 1 (ParentUpdate):
            // 4a. restore
            runner.EnqueueSuccess();
            // 4b. build
            runner.EnqueueSuccess();
            // 4c. test -> FAILS!
            runner.EnqueueFailure("error: Test 'TestFoo' failed with assertion error");

            // 5. Attempt 2 (CpmPin fallback):
            // 5a. restore
            runner.EnqueueSuccess();
            // 5b. build
            runner.EnqueueSuccess();
            // 5c. test -> SUCCEEDS!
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
            // Preflight clean, restore, build, and test
            runner.EnqueueSuccess();
            runner.EnqueueSuccess();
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

    [Fact]
    public async Task ParentUpdate_InMultiProjectSolution_UpdatesAllReferencingProjects()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "FixOrchMultiProj_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        try
        {
            var slnPath = Path.Combine(tempDir, "Test.sln");
            File.WriteAllText(slnPath, "");

            var proj1Path = Path.Combine(tempDir, "Proj1.csproj");
            File.WriteAllText(proj1Path, "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><PackageReference Include=\"ParentPkg\" Version=\"1.0.0\" /></ItemGroup></Project>");

            var proj2Path = Path.Combine(tempDir, "Proj2.csproj");
            File.WriteAllText(proj2Path, "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><PackageReference Include=\"ParentPkg\" Version=\"1.0.0\" /></ItemGroup></Project>");

            var proj1Obj = Path.Combine(tempDir, "obj1");
            Directory.CreateDirectory(proj1Obj);
            var proj2Obj = Path.Combine(tempDir, "obj2");
            Directory.CreateDirectory(proj2Obj);

            // Assets JSON for Proj1 and Proj2
            string CreateAssets(string projPath) => @"{
  ""version"": 3,
  ""targets"": {
    ""net8.0"": {
      ""ParentPkg/1.0.0"": { ""type"": ""package"", ""dependencies"": { ""TransitivePkg"": ""1.0.0"" } },
      ""TransitivePkg/1.0.0"": { ""type"": ""package"" }
    }
  },
  ""libraries"": {
    ""ParentPkg/1.0.0"": { ""type"": ""package"" },
    ""TransitivePkg/1.0.0"": { ""type"": ""package"" }
  },
  ""project"": {
    ""version"": ""1.0.0"",
    ""restore"": { ""projectUniqueName"": """ + projPath.Replace('\\', '/') + @""", ""projectName"": ""Proj"", ""projectPath"": """ + projPath.Replace('\\', '/') + @""" },
    ""frameworks"": { ""net8.0"": { ""dependencies"": { ""ParentPkg"": { ""target"": ""Package"", ""version"": ""[1.0.0, )"" } } } }
  }
}";
            var proj1Dir = Path.GetDirectoryName(proj1Path)!;
            var objDir = Path.Combine(proj1Dir, "obj");
            Directory.CreateDirectory(objDir);
            File.WriteAllText(Path.Combine(objDir, "project.assets.json"), CreateAssets(proj1Path));

            var runner = new TestDotnetRunner();
            // Preflight clean, restore, build, test
            runner.EnqueueSuccess();
            runner.EnqueueSuccess();
            runner.EnqueueSuccess();
            runner.EnqueueSuccess();

            // Attempt 1 (ParentUpdate): restore, build, test
            runner.EnqueueSuccess();
            runner.EnqueueSuccess();
            runner.EnqueueSuccess();

            var pkgClient = new TestNuGetPackageClient();
            pkgClient.PackageVersions["TransitivePkg"] = new List<NuGetVersion> { NuGetVersion.Parse("1.0.0"), NuGetVersion.Parse("1.0.5") };
            pkgClient.PackageVersions["ParentPkg"] = new List<NuGetVersion> { NuGetVersion.Parse("1.0.0"), NuGetVersion.Parse("1.1.0") };
            pkgClient.DependencyGroups[( "ParentPkg", NuGetVersion.Parse("1.1.0") )] = new List<NuGet.Packaging.PackageDependencyGroup>
            {
                new NuGet.Packaging.PackageDependencyGroup(
                    NuGet.Frameworks.NuGetFramework.ParseFolder("net8.0"),
                    new[] { new NuGet.Packaging.Core.PackageDependency("TransitivePkg", VersionRange.Parse("[1.0.5, )")) })
            };

            var scannerRunner = new TestDotnetRunner();
            var scanJson = @"
            {
                ""projects"": [
                    {
                        ""path"": """ + proj1Path.Replace('\\', '/') + @""",
                        ""frameworks"": [ { ""framework"": ""net8.0"", ""transitivePackages"": [ { ""id"": ""TransitivePkg"", ""resolvedVersion"": ""1.0.0"" } ] } ]
                    },
                    {
                        ""path"": """ + proj2Path.Replace('\\', '/') + @""",
                        ""frameworks"": [ { ""framework"": ""net8.0"", ""transitivePackages"": [ { ""id"": ""TransitivePkg"", ""resolvedVersion"": ""1.0.0"" } ] } ]
                    }
                ]
            }";
            scannerRunner.Enqueue(_ => new ProcessResult(0, scanJson, ""));
            // Post fix scan: no vulns
            scannerRunner.Enqueue(_ => new ProcessResult(0, "{\"projects\":[]}", ""));

            var scanner = new VulnerabilityScanner(scannerRunner);
            var resolver = new NuGetVersionResolver(pkgClient);
            var depGraph = new DependencyGraph(pkgClient);
            var xmlPatcher = new XmlProjectPatcher();

            var orchestrator = new FixOrchestrator(runner, scanner, resolver, depGraph, xmlPatcher);
            var options = new CliOptions(slnPath, DryRun: false, SkipTests: false);

            var summary = await orchestrator.RunAsync(options);

            Assert.Single(summary.Results);
            Assert.Equal(FixStatus.Fixed, summary.Results[0].Status);
            Assert.Equal(FixStrategy.ParentUpdate, summary.Results[0].Strategy);

            // Verify BOTH Proj1 and Proj2 were updated to ParentPkg 1.1.0!
            Assert.Contains("Version=\"1.1.0\"", File.ReadAllText(proj1Path));
            Assert.Contains("Version=\"1.1.0\"", File.ReadAllText(proj2Path));
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task SolutionWithShproj_IsSanitizedDuringOrchestration_AndOriginalSlnUntouched()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "FixOrchShproj_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        try
        {
            var slnPath = Path.Combine(tempDir, "MySolution.sln");
            var originalSlnContent = string.Join("\r\n", new[]
            {
                "Microsoft Visual Studio Solution File, Format Version 12.00",
                "Project(\"{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}\") = \"App\", \"App.csproj\", \"{11111111-1111-1111-1111-111111111111}\"",
                "EndProject",
                "Project(\"{D954291E-2A0B-460D-934E-DC6B0785DB48}\") = \"WebApi\", \"WebApi.shproj\", \"{22222222-2222-2222-2222-222222222222}\"",
                "EndProject",
                "Global",
                "EndGlobal"
            });
            File.WriteAllText(slnPath, originalSlnContent);

            var projPath = Path.Combine(tempDir, "App.csproj");
            File.WriteAllText(projPath, "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><PackageReference Include=\"PkgA\" Version=\"1.0.0\" /></ItemGroup></Project>");

            string? slnPathSeenByRunner = null;
            var runner = new TestDotnetRunner();
            runner.Enqueue(args =>
            {
                // Capture the sln argument passed to dotnet clean
                var parts = args.Split('"', StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length > 1) slnPathSeenByRunner = parts[1];
                return new ProcessResult(0, "OK", "");
            });
            runner.EnqueueSuccess(); // restore
            runner.EnqueueSuccess(); // build
            runner.EnqueueSuccess(); // test

            // Fix PkgA: restore, build, test
            runner.EnqueueSuccess();
            runner.EnqueueSuccess();
            runner.EnqueueSuccess();

            var pkgClient = new TestNuGetPackageClient();
            pkgClient.PackageVersions["PkgA"] = new List<NuGetVersion> { NuGetVersion.Parse("1.0.0"), NuGetVersion.Parse("1.0.5") };

            var scannerRunner = new TestDotnetRunner();
            var scanJson = @"{ ""projects"": [ { ""path"": """ + projPath.Replace('\\', '/') + @""", ""frameworks"": [ { ""framework"": ""net8.0"", ""topLevelPackages"": [ { ""id"": ""PkgA"", ""resolvedVersion"": ""1.0.0"" } ] } ] } ] }";
            scannerRunner.Enqueue(_ => new ProcessResult(0, scanJson, ""));
            scannerRunner.Enqueue(_ => new ProcessResult(0, "{\"projects\":[]}", ""));

            var scanner = new VulnerabilityScanner(scannerRunner);
            var resolver = new NuGetVersionResolver(pkgClient);
            var depGraph = new DependencyGraph(pkgClient);
            var xmlPatcher = new XmlProjectPatcher();

            var orchestrator = new FixOrchestrator(runner, scanner, resolver, depGraph, xmlPatcher);
            var options = new CliOptions(slnPath, DryRun: false, SkipTests: false);

            var summary = await orchestrator.RunAsync(options);

            Assert.Single(summary.Results);
            Assert.Equal(FixStatus.Fixed, summary.Results[0].Status);

            // 1. Verify runner was called with the temporary sanitized .sln (NOT the original .sln)
            Assert.NotNull(slnPathSeenByRunner);
            Assert.NotEqual(slnPath, slnPathSeenByRunner);
            Assert.Contains(".tmp_MySolution_", slnPathSeenByRunner);

            // 2. Verify temporary sanitized .sln was cleaned up and deleted
            Assert.False(File.Exists(slnPathSeenByRunner));

            // 3. Verify original .sln file on disk was NOT touched or modified
            Assert.Equal(originalSlnContent, File.ReadAllText(slnPath));
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task PreflightClean_ExecutesBeforeRestore_AtStartOfOrchestration()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "FixOrchCleanTest_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        try
        {
            var slnPath = Path.Combine(tempDir, "Test.sln");
            File.WriteAllText(slnPath, "");

            var runner = new TestDotnetRunner();
            runner.EnqueueSuccess(); // clean
            runner.EnqueueSuccess(); // restore
            runner.EnqueueSuccess(); // build

            var scannerRunner = new TestDotnetRunner();
            scannerRunner.Enqueue(_ => new ProcessResult(0, "{\"projects\":[]}", ""));

            var scanner = new VulnerabilityScanner(scannerRunner);
            var feedClient = new TestNuGetPackageClient();
            var resolver = new NuGetVersionResolver(feedClient);
            var depGraph = new DependencyGraph(feedClient);
            var xmlPatcher = new XmlProjectPatcher();

            var orchestrator = new FixOrchestrator(runner, scanner, resolver, depGraph, xmlPatcher);
            var options = new CliOptions(slnPath, DryRun: true, SkipTests: true);

            var summary = await orchestrator.RunAsync(options);

            Assert.Empty(summary.Results);
            Assert.True(runner.ExecutedCommands.Count >= 3);
            Assert.StartsWith("clean ", runner.ExecutedCommands[0]);
            Assert.StartsWith("restore ", runner.ExecutedCommands[1]);
            Assert.StartsWith("build --no-restore \"", runner.ExecutedCommands[2]);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task PreflightCleanFails_ContinuesToRestoreAndUsesNonIncrementalBuild()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "FixOrchCleanFallbackTest_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        try
        {
            var slnPath = Path.Combine(tempDir, "Test.sln");
            File.WriteAllText(slnPath, "");

            var runner = new TestDotnetRunner();
            runner.EnqueueFailure("NETSDK1004: Assets file not found. Run a NuGet package restore."); // clean fails
            runner.EnqueueSuccess(); // restore succeeds
            runner.EnqueueSuccess(); // build --no-restore --no-incremental succeeds

            var scannerRunner = new TestDotnetRunner();
            scannerRunner.Enqueue(_ => new ProcessResult(0, "{\"projects\":[]}", ""));

            var scanner = new VulnerabilityScanner(scannerRunner);
            var feedClient = new TestNuGetPackageClient();
            var resolver = new NuGetVersionResolver(feedClient);
            var depGraph = new DependencyGraph(feedClient);
            var xmlPatcher = new XmlProjectPatcher();

            var orchestrator = new FixOrchestrator(runner, scanner, resolver, depGraph, xmlPatcher);
            var options = new CliOptions(slnPath, DryRun: true, SkipTests: true);

            var summary = await orchestrator.RunAsync(options);

            Assert.Empty(summary.Results);
            Assert.Equal(3, runner.ExecutedCommands.Count);
            Assert.StartsWith("clean ", runner.ExecutedCommands[0]);
            Assert.StartsWith("restore ", runner.ExecutedCommands[1]);
            Assert.StartsWith("build --no-restore --no-incremental \"", runner.ExecutedCommands[2]);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task PreflightCleanAndRestoreFail_ThrowsInvalidOperationException()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "FixOrchCleanFailTest_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        try
        {
            var slnPath = Path.Combine(tempDir, "Test.sln");
            File.WriteAllText(slnPath, "");

            var runner = new TestDotnetRunner();
            runner.EnqueueFailure("MSB1009: Project file does not exist."); // clean fails
            runner.EnqueueFailure("MSB1009: Project file does not exist."); // restore fails

            var scannerRunner = new TestDotnetRunner();
            var scanner = new VulnerabilityScanner(scannerRunner);
            var feedClient = new TestNuGetPackageClient();
            var resolver = new NuGetVersionResolver(feedClient);
            var depGraph = new DependencyGraph(feedClient);
            var xmlPatcher = new XmlProjectPatcher();

            var orchestrator = new FixOrchestrator(runner, scanner, resolver, depGraph, xmlPatcher);
            var options = new CliOptions(slnPath, DryRun: false, SkipTests: false);

            var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => orchestrator.RunAsync(options));
            Assert.Contains("Initial 'dotnet restore' failed before any changes", ex.Message);
            Assert.Contains("MSB1009", ex.Message);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task ConfigurationOption_DefaultsToRelease_AndPassesSpecifiedConfigurationToCleanBuildAndTest()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "FixOrchConfigTest_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        try
        {
            var slnPath = Path.Combine(tempDir, "Test.sln");
            File.WriteAllText(slnPath, "");
            var projPath = Path.Combine(tempDir, "App.csproj");
            File.WriteAllText(projPath, "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><PackageReference Include=\"PkgA\" Version=\"1.0.0\" /></ItemGroup></Project>");

            var runnerDefault = new TestDotnetRunner();
            runnerDefault.EnqueueSuccess(); // 0: preflight clean
            runnerDefault.EnqueueSuccess(); // 1: preflight restore
            runnerDefault.EnqueueSuccess(); // 2: preflight build
            runnerDefault.EnqueueSuccess(); // 3: preflight test
            runnerDefault.EnqueueSuccess(); // 4: outdated package list
            runnerDefault.EnqueueSuccess(); // 5: validate restore
            runnerDefault.EnqueueSuccess(); // 6: validate build
            runnerDefault.EnqueueSuccess(); // 7: validate test

            var pkgClient = new TestNuGetPackageClient();
            pkgClient.PackageVersions["PkgA"] = new List<NuGetVersion> { NuGetVersion.Parse("1.0.0"), NuGetVersion.Parse("1.0.5") };

            var scanJson = @"{ ""projects"": [ { ""path"": """ + projPath.Replace('\\', '/') + @""", ""frameworks"": [ { ""framework"": ""net8.0"", ""topLevelPackages"": [ { ""id"": ""PkgA"", ""resolvedVersion"": ""1.0.0"" } ] } ] } ] }";
            var scannerRunnerDefault = new TestDotnetRunner();
            scannerRunnerDefault.Enqueue(_ => new ProcessResult(0, scanJson, ""));
            scannerRunnerDefault.Enqueue(_ => new ProcessResult(0, "{\"projects\":[]}", ""));

            var orchestratorDefault = new FixOrchestrator(
                runnerDefault,
                new VulnerabilityScanner(scannerRunnerDefault),
                new NuGetVersionResolver(pkgClient),
                new DependencyGraph(pkgClient),
                new XmlProjectPatcher());

            var defaultSummary = await orchestratorDefault.RunAsync(new CliOptions(slnPath, DryRun: false, SkipTests: false));
            Assert.Single(defaultSummary.Results);
            Assert.Equal(FixStatus.Fixed, defaultSummary.Results[0].Status);

            Assert.Equal(8, runnerDefault.ExecutedCommands.Count);
            Assert.EndsWith(" -c Release", runnerDefault.ExecutedCommands[0]); // preflight clean
            Assert.DoesNotContain("-c ", runnerDefault.ExecutedCommands[1]);   // preflight restore
            Assert.EndsWith(" -c Release", runnerDefault.ExecutedCommands[2]); // preflight build
            Assert.EndsWith(" -c Release", runnerDefault.ExecutedCommands[3]); // preflight test
            Assert.StartsWith("list ", runnerDefault.ExecutedCommands[4]);     // outdated list
            Assert.DoesNotContain("-c ", runnerDefault.ExecutedCommands[5]);   // validate restore
            Assert.EndsWith(" -c Release", runnerDefault.ExecutedCommands[6]); // validate build
            Assert.EndsWith(" -c Release", runnerDefault.ExecutedCommands[7]); // validate test

            // Verify explicit Debug configuration override
            File.WriteAllText(projPath, "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><PackageReference Include=\"PkgA\" Version=\"1.0.0\" /></ItemGroup></Project>");
            var runnerDebug = new TestDotnetRunner();
            runnerDebug.EnqueueSuccess(); // clean
            runnerDebug.EnqueueSuccess(); // restore
            runnerDebug.EnqueueSuccess(); // build
            runnerDebug.EnqueueSuccess(); // test

            var scannerRunnerDebug = new TestDotnetRunner();
            scannerRunnerDebug.Enqueue(_ => new ProcessResult(0, "{\"projects\":[]}", ""));

            var orchestratorDebug = new FixOrchestrator(
                runnerDebug,
                new VulnerabilityScanner(scannerRunnerDebug),
                new NuGetVersionResolver(pkgClient),
                new DependencyGraph(pkgClient),
                new XmlProjectPatcher());

            await orchestratorDebug.RunAsync(new CliOptions(slnPath, DryRun: false, SkipTests: false, Configuration: "Debug"));
            Assert.EndsWith(" -c Debug", runnerDebug.ExecutedCommands[0]); // clean
            Assert.EndsWith(" -c Debug", runnerDebug.ExecutedCommands[2]); // build
            Assert.EndsWith(" -c Debug", runnerDebug.ExecutedCommands[3]); // test
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }
}
