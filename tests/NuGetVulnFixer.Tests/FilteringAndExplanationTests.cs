using NuGet.Versioning;
using Xunit;

namespace NuGetVulnFixer.Tests;

public class FilteringAndExplanationTests
{
    [Fact]
    public async Task FixLevels_FiltersOutNonMatchingSeverities_MarksThemAsSkipped()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "FixLevelsTest_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        try
        {
            var slnPath = Path.Combine(tempDir, "Test.sln");
            File.WriteAllText(slnPath, "");

            var projPath = Path.Combine(tempDir, "App.csproj");
            File.WriteAllText(projPath, "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><PackageReference Include=\"PkgLow\" Version=\"1.0.0\" /></ItemGroup></Project>");

            var runner = new TestDotnetRunner();
            // Preflight clean, restore & build
            runner.EnqueueSuccess();
            runner.EnqueueSuccess();
            runner.EnqueueSuccess();

            var scannerRunner = new TestDotnetRunner();
            var scanJson = @"
            {
                ""projects"": [
                    {
                        ""path"": """ + projPath.Replace('\\', '/') + @""",
                        ""frameworks"": [
                            {
                                ""framework"": ""net8.0"",
                                ""topLevelPackages"": [
                                    {
                                        ""id"": ""PkgLow"",
                                        ""resolvedVersion"": ""1.0.0"",
                                        ""vulnerabilities"": [
                                            {
                                                ""severity"": ""Low"",
                                                ""advisoryurl"": ""https://github.com/advisories/GHSA-low""
                                            }
                                        ]
                                    }
                                ]
                            }
                        ]
                    }
                ]
            }";
            scannerRunner.Enqueue(_ => new ProcessResult(0, scanJson, ""));

            var scanner = new VulnerabilityScanner(scannerRunner);
            var pkgClient = new TestNuGetPackageClient();
            var resolver = new NuGetVersionResolver(pkgClient);
            var depGraph = new DependencyGraph(pkgClient);
            var xmlPatcher = new XmlProjectPatcher();

            var orchestrator = new FixOrchestrator(runner, scanner, resolver, depGraph, xmlPatcher);
            var options = new CliOptions(
                slnPath,
                DryRun: true,
                SkipTests: true,
                FixLevels: new HashSet<VulnerabilitySeverity> { VulnerabilitySeverity.Critical, VulnerabilitySeverity.High });

            var summary = await orchestrator.RunAsync(options);

            Assert.Single(summary.Results);
            var result = summary.Results[0];
            Assert.Equal("PkgLow", result.PackageId);
            Assert.Equal(FixStatus.Skipped, result.Status);
            Assert.Equal(FixStrategy.None, result.Strategy);
            Assert.NotNull(result.SkipReason);
            Assert.Contains("Low", result.SkipReason);
            Assert.Contains("--fix-levels", result.SkipReason);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public async Task SkipTestProjects_SkipsPackagesOnlyUsedInTestProjects()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "SkipTestProj_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        try
        {
            var slnPath = Path.Combine(tempDir, "Test.sln");
            File.WriteAllText(slnPath, "");

            var testProjPath = Path.Combine(tempDir, "App.Tests.csproj");
            File.WriteAllText(testProjPath, "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><IsTestProject>true</IsTestProject></PropertyGroup><ItemGroup><PackageReference Include=\"TestPkg\" Version=\"1.0.0\" /></ItemGroup></Project>");

            var runner = new TestDotnetRunner();
            // Preflight clean, restore & build
            runner.EnqueueSuccess();
            runner.EnqueueSuccess();
            runner.EnqueueSuccess();

            var scannerRunner = new TestDotnetRunner();
            var scanJson = @"
            {
                ""projects"": [
                    {
                        ""path"": """ + testProjPath.Replace('\\', '/') + @""",
                        ""frameworks"": [
                            {
                                ""framework"": ""net8.0"",
                                ""topLevelPackages"": [
                                    {
                                        ""id"": ""TestPkg"",
                                        ""resolvedVersion"": ""1.0.0"",
                                        ""vulnerabilities"": [
                                            {
                                                ""severity"": ""High"",
                                                ""advisoryurl"": ""https://github.com/advisories/GHSA-test""
                                            }
                                        ]
                                    }
                                ]
                            }
                        ]
                    }
                ]
            }";
            scannerRunner.Enqueue(_ => new ProcessResult(0, scanJson, ""));

            var scanner = new VulnerabilityScanner(scannerRunner);
            var pkgClient = new TestNuGetPackageClient();
            var resolver = new NuGetVersionResolver(pkgClient);
            var depGraph = new DependencyGraph(pkgClient);
            var xmlPatcher = new XmlProjectPatcher();

            var orchestrator = new FixOrchestrator(runner, scanner, resolver, depGraph, xmlPatcher);
            var options = new CliOptions(
                slnPath,
                DryRun: true,
                SkipTests: true,
                SkipTestProjects: true);

            var summary = await orchestrator.RunAsync(options);

            Assert.Single(summary.Results);
            var result = summary.Results[0];
            Assert.Equal("TestPkg", result.PackageId);
            Assert.Equal(FixStatus.Skipped, result.Status);
            Assert.NotNull(result.SkipReason);
            Assert.Contains("--skip-test-projects", result.SkipReason);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public async Task SkipTestSolutions_SkipsSolutionWhenTestProjectsExist()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "SkipTestSln_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        try
        {
            var slnPath = Path.Combine(tempDir, "Test.sln");
            var slnContent = @"
Microsoft Visual Studio Solution File, Format Version 12.00
Project(""{9A19103F-16F7-4668-BE54-9A1E7A4F7556}"") = ""App.Tests"", ""App.Tests.csproj"", ""{BBB}""
EndProject
";
            File.WriteAllText(slnPath, slnContent);
            File.WriteAllText(Path.Combine(tempDir, "App.Tests.csproj"), "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><IsTestProject>true</IsTestProject></PropertyGroup></Project>");

            var runner = new TestDotnetRunner();
            var scannerRunner = new TestDotnetRunner();
            var scanner = new VulnerabilityScanner(scannerRunner);
            var pkgClient = new TestNuGetPackageClient();
            var resolver = new NuGetVersionResolver(pkgClient);
            var depGraph = new DependencyGraph(pkgClient);
            var xmlPatcher = new XmlProjectPatcher();

            var orchestrator = new FixOrchestrator(runner, scanner, resolver, depGraph, xmlPatcher);
            var options = new CliOptions(
                slnPath,
                DryRun: true,
                SkipTests: true,
                SkipTestSolutions: true);

            var summary = await orchestrator.RunAsync(options);

            Assert.Empty(summary.Results);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public void StrategyExplainer_ProvidesClearReasonsWithoutObscureAttemptNumbers()
    {
        var directResult = new PackageFixResult(
            "DirectPkg",
            NuGetVersion.Parse("1.0.0"),
            NuGetVersion.Parse("1.0.1"),
            IsDirect: true,
            FixStatus.Fixed,
            FixStrategy.DirectUpdate,
            new[] { new VulnerabilityAdvisory("High", "https://example.com") },
            new[] { "App.csproj" },
            new[] { "App.csproj" },
            FallbackReason: null,
            Attempt1FailureReason: null,
            Attempt2FailureReason: null,
            SkipReason: null);

        var directReason = StrategyExplainer.GetReason(directResult);
        Assert.Contains("Прямая зависимость", directReason);
        Assert.Contains("1.0.1", directReason);

        var cpmPinResult = new PackageFixResult(
            "TransitivePkg",
            NuGetVersion.Parse("1.0.0"),
            NuGetVersion.Parse("1.0.2"),
            IsDirect: false,
            FixStatus.Fixed,
            FixStrategy.CpmPin,
            new[] { new VulnerabilityAdvisory("Critical", "https://example.com") },
            new[] { "App.csproj" },
            new[] { "Directory.Packages.props" },
            FallbackReason: "Parent update failed tests with assertion error",
            Attempt1FailureReason: null,
            Attempt2FailureReason: null,
            SkipReason: null);

        var cpmReason = StrategyExplainer.GetReason(cpmPinResult);
        Assert.Contains("Основная стратегия (обновления родительского пакета) не сработала", cpmReason);
        Assert.Contains("Parent update failed tests with assertion error", cpmReason);
        Assert.Contains("Directory.Packages.props", cpmReason);
        Assert.DoesNotContain("Попытка 1", cpmReason);
        Assert.DoesNotContain("Попытка 2", cpmReason);

        var failedResult = new PackageFixResult(
            "FailedPkg",
            NuGetVersion.Parse("2.0.0"),
            NuGetVersion.Parse("2.0.1"),
            IsDirect: false,
            FixStatus.Failed,
            FixStrategy.None,
            new[] { new VulnerabilityAdvisory("Medium", "https://example.com") },
            new[] { "App.csproj" },
            Array.Empty<string>(),
            FallbackReason: null,
            Attempt1FailureReason: "No parent update",
            Attempt2FailureReason: "Compile error CS0103",
            SkipReason: null);

        var failedReason = StrategyExplainer.GetReason(failedResult);
        Assert.Contains("Основная стратегия (Обновление родительского пакета): No parent update", failedReason);
        Assert.Contains("Резервная стратегия (закрепление версии / Pinning): Compile error CS0103", failedReason);
        Assert.DoesNotContain("Попытка 1", failedReason);
        Assert.DoesNotContain("Попытка 2", failedReason);
    }
}
