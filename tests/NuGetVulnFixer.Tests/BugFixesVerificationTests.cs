using System.Text.RegularExpressions;
using System.Xml.Linq;
using NuGet.Packaging;
using NuGet.Packaging.Core;
using NuGet.Versioning;
using Xunit;

namespace NuGetVulnFixer.Tests;

public class BugFixesVerificationTests
{
    [Fact]
    public void CliOptions_PositionalSlnAfterFixLevels_ParsesCorrectly()
    {
        var tempSln = Path.GetTempFileName();
        var realSln = Path.ChangeExtension(tempSln, ".sln");
        File.Move(tempSln, realSln);

        try
        {
            var args = new[] { "--fix-levels", "Critical", "High", realSln };
            var opts = CliOptions.Parse(args);

            Assert.Equal(realSln, opts.SlnPath);
            Assert.NotNull(opts.FixLevels);
            Assert.Equal(2, opts.FixLevels.Count);
            Assert.Contains(VulnerabilitySeverity.Critical, opts.FixLevels);
            Assert.Contains(VulnerabilitySeverity.High, opts.FixLevels);
        }
        finally
        {
            if (File.Exists(realSln)) File.Delete(realSln);
        }
    }

    [Fact]
    public void CliOptions_DirectoryWithStaleTmpSln_IgnoresTmpAndResolvesRealSln()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "CliTmpTest_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        try
        {
            var realSln = Path.Combine(tempDir, "MySolution.sln");
            File.WriteAllText(realSln, "Microsoft Visual Studio Solution File, Format Version 12.00");

            var staleTmpSln = Path.Combine(tempDir, ".tmp_MySolution_12345.sln");
            File.WriteAllText(staleTmpSln, "Microsoft Visual Studio Solution File, Format Version 12.00");

            var opts = CliOptions.Parse(new[] { tempDir });
            Assert.Equal(realSln, opts.SlnPath);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void TestProjectDetector_ProjectPathWithTestInUpperFolder_DoesNotTriggerFalsePositive()
    {
        // When directory path contains "test" in root folders, like C:\test\repo\src\App\App.csproj
        var projPath = @"C:\test\repo\src\App\App.csproj";
        var slnDir = @"C:\test\repo";

        Assert.False(TestProjectDetector.IsTestProject(projPath, slnDir));
        Assert.False(TestProjectDetector.IsTestProject(projPath));
    }

    [Fact]
    public void TestProjectDetector_WhitespaceInIsTestProject_ParsedCorrectly()
    {
        var tempFile = Path.GetTempFileName() + ".csproj";
        try
        {
            var content = "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><IsTestProject> false </IsTestProject></PropertyGroup><ItemGroup><PackageReference Include=\"xunit\" Version=\"2.9.0\" /></ItemGroup></Project>";
            File.WriteAllText(tempFile, content);

            Assert.False(TestProjectDetector.IsTestProject(tempFile));
        }
        finally
        {
            if (File.Exists(tempFile)) File.Delete(tempFile);
        }
    }

    [Fact]
    public void XmlProjectPatcher_NamespacedXml_InheritsNamespaceWithoutEmptyXmlns()
    {
        var tempFile = Path.GetTempFileName();
        try
        {
            var content = "<Project xmlns=\"http://schemas.microsoft.com/developer/msbuild/2003\"><ItemGroup><PackageReference Include=\"Existing\" Version=\"1.0\" /></ItemGroup></Project>";
            File.WriteAllText(tempFile, content);

            var patcher = new XmlProjectPatcher();
            patcher.UpdateOrAddPackageReference(tempFile, "NewPackage", "2.0.0");

            var updatedXml = File.ReadAllText(tempFile);
            Assert.Contains("NewPackage", updatedXml);
            Assert.DoesNotContain("xmlns=\"\"", updatedXml);
        }
        finally
        {
            if (File.Exists(tempFile)) File.Delete(tempFile);
        }
    }

    [Fact]
    public void VulnerabilityScanner_MalformedJson_DoesNotThrow()
    {
        var noisyOutput = "warning: formatting issue {0} in project\n{not-valid-json";
        var groups = VulnerabilityScanner.ParseVulnerabilitiesJson(noisyOutput);

        Assert.Empty(groups);
    }

    [Fact]
    public async Task FixOrchestrator_WhenCanceledDuringValidation_RollsBackFilesAtomically()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "FixRollback_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        try
        {
            var slnPath = Path.Combine(tempDir, "Test.sln");
            File.WriteAllText(slnPath, "");

            var projPath = Path.Combine(tempDir, "App.csproj");
            var originalProjContent = "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><PackageReference Include=\"DirectLib\" Version=\"1.0.0\" /></ItemGroup></Project>";
            File.WriteAllText(projPath, originalProjContent);

            var runner = new TestDotnetRunner();
            // Preflight clean, restore and build
            runner.EnqueueSuccess();
            runner.EnqueueSuccess();
            runner.EnqueueSuccess();

            // Attempt 1 validation restore: throws OperationCanceledException!
            runner.Enqueue(_ => throw new OperationCanceledException("Simulated cancellation"));

            var pkgClient = new TestNuGetPackageClient();
            pkgClient.PackageVersions["DirectLib"] = new List<NuGetVersion>
            {
                NuGetVersion.Parse("1.0.0"),
                NuGetVersion.Parse("1.0.5")
            };

            var scannerRunner = new TestDotnetRunner();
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
                                        ""id"": ""DirectLib"",
                                        ""resolvedVersion"": ""1.0.0"",
                                        ""vulnerabilities"": [
                                            {
                                                ""severity"": ""High"",
                                                ""advisoryurl"": ""https://github.com/advisories/GHSA-1""
                                            }
                                        ]
                                    }
                                ]
                            }
                        ]
                    }
                ]
            }";
            scannerRunner.Enqueue(_ => new ProcessResult(0, initialJson, ""));

            var scanner = new VulnerabilityScanner(scannerRunner);
            var resolver = new NuGetVersionResolver(pkgClient);
            var depGraph = new DependencyGraph(pkgClient);
            var xmlPatcher = new XmlProjectPatcher();

            var orchestrator = new FixOrchestrator(runner, scanner, resolver, depGraph, xmlPatcher, new TestOutdatedPackageResolver());
            var options = new CliOptions(slnPath, DryRun: false, SkipTests: true);

            await Assert.ThrowsAsync<OperationCanceledException>(async () =>
            {
                await orchestrator.RunAsync(options);
            });

            // The file on disk MUST have been rolled back to original content!
            var currentContent = File.ReadAllText(projPath);
            Assert.Equal(originalProjContent, currentContent);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task FindParentCandidateVersion_PrioritizesCompatibleMinimalSafeParentOverBlindLatest()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "ParentPriTest_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        var objDir = Path.Combine(tempDir, "obj");
        Directory.CreateDirectory(objDir);

        try
        {
            var slnPath = Path.Combine(tempDir, "Test.sln");
            File.WriteAllText(slnPath, "");

            var projPath = Path.Combine(tempDir, "App.csproj");
            File.WriteAllText(projPath, "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><PackageReference Include=\"ParentPkg\" Version=\"1.0.0\" /></ItemGroup></Project>");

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
    ""ParentPkg/1.0.0"": { ""type"": ""package"" },
    ""TransitivePkg/1.0.0"": { ""type"": ""package"" }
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
            // Preflight clean, restore & build
            runner.EnqueueSuccess();
            runner.EnqueueSuccess();
            runner.EnqueueSuccess();
            // Validation restore & build
            runner.EnqueueSuccess();
            runner.EnqueueSuccess();

            var pkgClient = new TestNuGetPackageClient();
            // TransitivePkg safe version is 1.0.5
            pkgClient.PackageVersions["TransitivePkg"] = new List<NuGetVersion>
            {
                NuGetVersion.Parse("1.0.0"),
                NuGetVersion.Parse("1.0.5")
            };

            // ParentPkg has versions 1.0.0, 1.1.0, 1.2.0, and 1.3.0
            pkgClient.PackageVersions["ParentPkg"] = new List<NuGetVersion>
            {
                NuGetVersion.Parse("1.0.0"),
                NuGetVersion.Parse("1.1.0"),
                NuGetVersion.Parse("1.2.0"),
                NuGetVersion.Parse("1.3.0")
            };

            // 1.1.0 still only requires TransitivePkg 1.0.0 (not safe)
            pkgClient.DependencyGroups[( "ParentPkg", NuGetVersion.Parse("1.1.0") )] = new List<PackageDependencyGroup>
            {
                new PackageDependencyGroup(
                    NuGet.Frameworks.NuGetFramework.ParseFolder("net8.0"),
                    new[] { new PackageDependency("TransitivePkg", VersionRange.Parse("[1.0.0, )")) })
            };

            // 1.2.0 requires TransitivePkg >= 1.0.5 (SAFE!)
            pkgClient.DependencyGroups[( "ParentPkg", NuGetVersion.Parse("1.2.0") )] = new List<PackageDependencyGroup>
            {
                new PackageDependencyGroup(
                    NuGet.Frameworks.NuGetFramework.ParseFolder("net8.0"),
                    new[] { new PackageDependency("TransitivePkg", VersionRange.Parse("[1.0.5, )")) })
            };

            // 1.3.0 also requires TransitivePkg >= 1.0.5 (but 1.2.0 is minimal!)
            pkgClient.DependencyGroups[( "ParentPkg", NuGetVersion.Parse("1.3.0") )] = new List<PackageDependencyGroup>
            {
                new PackageDependencyGroup(
                    NuGet.Frameworks.NuGetFramework.ParseFolder("net8.0"),
                    new[] { new PackageDependency("TransitivePkg", VersionRange.Parse("[1.0.5, )")) })
            };

            var scannerRunner = new TestDotnetRunner();
            var initialJson = @"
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
                                                ""advisoryurl"": ""https://github.com/advisories/GHSA-1""
                                            }
                                        ]
                                    }
                                ]
                            }
                        ]
                    }
                ]
            }";
            scannerRunner.Enqueue(_ => new ProcessResult(0, initialJson, ""));
            scannerRunner.Enqueue(_ => new ProcessResult(0, "{\"projects\":[]}", ""));

            var scanner = new VulnerabilityScanner(scannerRunner);
            var resolver = new NuGetVersionResolver(pkgClient);
            var depGraph = new DependencyGraph(pkgClient);
            var xmlPatcher = new XmlProjectPatcher();

            var orchestrator = new FixOrchestrator(runner, scanner, resolver, depGraph, xmlPatcher, new TestOutdatedPackageResolver());
            var options = new CliOptions(slnPath, DryRun: false, SkipTests: true);

            var summary = await orchestrator.RunAsync(options);

            Assert.Single(summary.Results);
            var res = summary.Results[0];
            Assert.Equal(FixStrategy.ParentUpdate, res.Strategy);
            Assert.Equal(FixStatus.Fixed, res.Status);

            // Verify that App.csproj updated ParentPkg to 1.2.0 (minimal safe), NOT 1.3.0!
            var updatedCsproj = File.ReadAllText(projPath);
            Assert.Contains("Include=\"ParentPkg\" Version=\"1.2.0\"", updatedCsproj);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void DotnetPackageSearchResolver_ParseJson_ExtractsVersionsCorrectly()
    {
        var json = @"{
  ""version"": 2,
  ""searchResult"": [
    {
      ""sourceName"": ""AzDevOpsFeed"",
      ""packages"": [
        { ""id"": ""Directum.Foundation.Microservices"", ""version"": ""2.1.0"" },
        { ""id"": ""Directum.Foundation.Microservices"", ""version"": ""2.3.0"" },
        { ""id"": ""Directum.Foundation.Microservices"", ""version"": ""2.4.1"" }
      ]
    }
  ]
}";
        var versions = DotnetPackageSearchResolver.ParsePackageSearchJson(json, "Directum.Foundation.Microservices");
        Assert.Equal(3, versions.Count);
        Assert.Equal(NuGetVersion.Parse("2.1.0"), versions[0]);
        Assert.Equal(NuGetVersion.Parse("2.3.0"), versions[1]);
        Assert.Equal(NuGetVersion.Parse("2.4.1"), versions[2]);
    }

    [Fact]
    public async Task DependencyGraph_WhenCandidateOnlySupportsHigherTfm_CandidateIsRejected()
    {
        var client = new TestNuGetPackageClient();
        client.PackageVersions["ParentLib"] = new List<NuGetVersion>
        {
            NuGetVersion.Parse("2.1.0"),
            NuGetVersion.Parse("2.4.1")
        };
        // Candidate 2.4.1 only supports net10.0!
        client.DependencyGroups[( "ParentLib", NuGetVersion.Parse("2.4.1") )] = new List<PackageDependencyGroup>
        {
            new PackageDependencyGroup(
                NuGet.Frameworks.NuGetFramework.ParseFolder("net10.0"),
                new[] { new PackageDependency("TransitiveLib", VersionRange.Parse("[1.0.5, )")) })
        };

        var depGraph = new DependencyGraph(client);
        // Project is net8.0
        var (cand, reason) = await depGraph.FindCompatibleParentUpdateAsync(
            "ParentLib",
            NuGetVersion.Parse("2.1.0"),
            "TransitiveLib",
            NuGetVersion.Parse("1.0.5"),
            "net8.0");

        Assert.Null(cand);
        Assert.NotNull(reason);
    }

    [Fact]
    public async Task FixOrchestrator_WhenLatestParentFailsWithNU1202_BacktracksToCompatibleVersion()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "NU1202Test_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        var objDir = Path.Combine(tempDir, "obj");
        Directory.CreateDirectory(objDir);

        try
        {
            var slnPath = Path.Combine(tempDir, "PushNotificationProxy.sln");
            File.WriteAllText(slnPath, "");

            var projPath = Path.Combine(tempDir, "Service.csproj");
            File.WriteAllText(projPath, "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><PackageReference Include=\"Directum.Foundation.Microservices\" Version=\"2.1.0\" /></ItemGroup></Project>");

            var assetsJson = @"{
  ""version"": 3,
  ""targets"": {
    ""net8.0"": {
      ""Directum.Foundation.Microservices/2.1.0"": {
        ""type"": ""package"",
        ""dependencies"": {
          ""VulnTransitive"": ""1.0.0""
        }
      },
      ""VulnTransitive/1.0.0"": {
        ""type"": ""package""
      }
    }
  },
  ""libraries"": {
    ""Directum.Foundation.Microservices/2.1.0"": { ""type"": ""package"" },
    ""VulnTransitive/1.0.0"": { ""type"": ""package"" }
  },
  ""project"": {
    ""version"": ""1.0.0"",
    ""restore"": {
      ""projectUniqueName"": """ + projPath.Replace('\\', '/') + @""",
      ""projectName"": ""Service"",
      ""projectPath"": """ + projPath.Replace('\\', '/') + @"""
    },
    ""frameworks"": {
      ""net8.0"": {
        ""dependencies"": {
          ""Directum.Foundation.Microservices"": {
            ""target"": ""Package"",
            ""version"": ""[2.1.0, )""
          }
        }
      }
    }
  }
}";
            File.WriteAllText(Path.Combine(objDir, "project.assets.json"), assetsJson);

            var runner = new TestDotnetRunner();
            // Preflight clean, restore & build
            runner.EnqueueSuccess();
            runner.EnqueueSuccess();
            runner.EnqueueSuccess();

            // Candidate 1 (2.4.1): restore fails with NU1202!
            runner.EnqueueFailure("error NU1202: Пакет Directum.Foundation.Microservices 2.4.1 несовместим с net8.0 (.NETCoreApp,Version=v8.0). Пакет Directum.Foundation.Microservices 2.4.1 поддерживает: net10.0");

            // Candidate 2 (2.3.0): restore & build succeed!
            runner.EnqueueSuccess(); // restore
            runner.EnqueueSuccess(); // build

            var pkgClient = new TestNuGetPackageClient();
            pkgClient.PackageVersions["VulnTransitive"] = new List<NuGetVersion>
            {
                NuGetVersion.Parse("1.0.0"),
                NuGetVersion.Parse("1.0.5")
            };

            var scannerRunner = new TestDotnetRunner();
            var initialJson = @"
            {
                ""projects"": [
                    {
                        ""path"": """ + projPath.Replace('\\', '/') + @""",
                        ""frameworks"": [
                            {
                                ""framework"": ""net8.0"",
                                ""transitivePackages"": [
                                    {
                                        ""id"": ""VulnTransitive"",
                                        ""resolvedVersion"": ""1.0.0"",
                                        ""vulnerabilities"": [
                                            {
                                                ""severity"": ""High"",
                                                ""advisoryurl"": ""https://github.com/advisories/GHSA-123""
                                            }
                                        ]
                                    }
                                ]
                            }
                        ]
                    }
                ]
            }";
            scannerRunner.Enqueue(_ => new ProcessResult(0, initialJson, ""));
            // Post-fix scan: resolved by 2.3.0!
            scannerRunner.Enqueue(_ => new ProcessResult(0, "{\"projects\":[]}", ""));

            var searchResolver = new TestPackageSearchResolver();
            searchResolver.Versions["Directum.Foundation.Microservices"] = new List<NuGetVersion>
            {
                NuGetVersion.Parse("2.1.0"),
                NuGetVersion.Parse("2.3.0"),
                NuGetVersion.Parse("2.4.1")
            };

            var scanner = new VulnerabilityScanner(scannerRunner);
            var resolver = new NuGetVersionResolver(pkgClient);
            var depGraph = new DependencyGraph(pkgClient);
            var xmlPatcher = new XmlProjectPatcher();

            var orchestrator = new FixOrchestrator(runner, scanner, resolver, depGraph, xmlPatcher, new TestOutdatedPackageResolver(), searchResolver);
            var options = new CliOptions(slnPath, DryRun: false, SkipTests: true);

            var summary = await orchestrator.RunAsync(options);

            Assert.Single(summary.Results);
            var res = summary.Results[0];
            Assert.Equal(FixStrategy.ParentUpdate, res.Strategy);
            Assert.Equal(FixStatus.Fixed, res.Status);

            // Assert that Service.csproj was updated to 2.3.0 (compatible with net8.0), NOT 2.4.1!
            var updatedCsproj = File.ReadAllText(projPath);
            Assert.Contains("Include=\"Directum.Foundation.Microservices\" Version=\"2.3.0\"", updatedCsproj);
            Assert.DoesNotContain("2.4.1", updatedCsproj);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }
}

public class TestPackageSearchResolver : IPackageSearchResolver
{
    public Dictionary<string, List<NuGetVersion>> Versions { get; } = new(StringComparer.OrdinalIgnoreCase);

    public Task<IReadOnlyList<NuGetVersion>> SearchPackageVersionsAsync(
        string packageId,
        string workingDirectory,
        string configFile = "",
        CancellationToken cancellationToken = default)
    {
        if (Versions.TryGetValue(packageId, out var list))
        {
            return Task.FromResult<IReadOnlyList<NuGetVersion>>(list);
        }
        return Task.FromResult<IReadOnlyList<NuGetVersion>>(Array.Empty<NuGetVersion>());
    }
}
