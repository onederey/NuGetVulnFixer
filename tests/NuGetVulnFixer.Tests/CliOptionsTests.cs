using Xunit;

namespace NuGetVulnFixer.Tests;

public class CliOptionsTests
{
    [Fact]
    public void Parse_ValidArguments_Succeeds()
    {
        var tempSln = Path.GetTempFileName();
        var realSln = Path.ChangeExtension(tempSln, ".sln");
        File.Move(tempSln, realSln);

        try
        {
            var args = new[] { realSln, "--dry-run", "--skip-tests", "--allow-major", "--verbose", "--report", "custom-report.md" };
            var opts = CliOptions.Parse(args);

            Assert.Equal(realSln, opts.SlnPath);
            Assert.True(opts.DryRun);
            Assert.True(opts.SkipTests);
            Assert.True(opts.AllowMajor);
            Assert.True(opts.Verbose);
            Assert.EndsWith("custom-report.md", opts.ReportPath);
            Assert.Null(opts.FixLevels);
            Assert.False(opts.SkipTestProjects);
            Assert.False(opts.SkipTestSolutions);
            Assert.Equal("Release", opts.Configuration);
        }
        finally
        {
            if (File.Exists(realSln)) File.Delete(realSln);
        }
    }

    [Fact]
    public void Parse_FixLevelsAndTestProjectFlags_ParsedCorrectly()
    {
        var tempSln = Path.GetTempFileName();
        var realSln = Path.ChangeExtension(tempSln, ".sln");
        File.Move(tempSln, realSln);

        try
        {
            var args = new[] { realSln, "--fix-levels", "Critical", "High", "Medium", "--skip-test-projects", "--skip-test-solutions" };
            var opts = CliOptions.Parse(args);

            Assert.NotNull(opts.FixLevels);
            Assert.Equal(3, opts.FixLevels.Count);
            Assert.Contains(VulnerabilitySeverity.Critical, opts.FixLevels);
            Assert.Contains(VulnerabilitySeverity.High, opts.FixLevels);
            Assert.Contains(VulnerabilitySeverity.Moderate, opts.FixLevels);
            Assert.True(opts.SkipTestProjects);
            Assert.True(opts.SkipTestSolutions);
        }
        finally
        {
            if (File.Exists(realSln)) File.Delete(realSln);
        }
    }

    [Fact]
    public void Parse_FixLevelsWithEqualsSignAndAliases_ParsedCorrectly()
    {
        var tempSln = Path.GetTempFileName();
        var realSln = Path.ChangeExtension(tempSln, ".sln");
        File.Move(tempSln, realSln);

        try
        {
            var args = new[] { realSln, "--fix-levels=Moderate,Low", "--exclude-test-projects" };
            var opts = CliOptions.Parse(args);

            Assert.NotNull(opts.FixLevels);
            Assert.Equal(2, opts.FixLevels.Count);
            Assert.Contains(VulnerabilitySeverity.Moderate, opts.FixLevels);
            Assert.Contains(VulnerabilitySeverity.Low, opts.FixLevels);
            Assert.True(opts.SkipTestProjects);
        }
        finally
        {
            if (File.Exists(realSln)) File.Delete(realSln);
        }
    }

    [Fact]
    public void Parse_FixLevelsUnknownSeverity_ThrowsArgumentException()
    {
        var tempSln = Path.GetTempFileName();
        var realSln = Path.ChangeExtension(tempSln, ".sln");
        File.Move(tempSln, realSln);

        try
        {
            var args = new[] { realSln, "--fix-levels", "UltraCritical" };
            Assert.Throws<ArgumentException>(() => CliOptions.Parse(args));
        }
        finally
        {
            if (File.Exists(realSln)) File.Delete(realSln);
        }
    }

    [Fact]
    public void Parse_ConfigFileOption_ResolvesFullPath()
    {
        var tempSln = Path.GetTempFileName();
        var realSln = Path.ChangeExtension(tempSln, ".sln");
        File.Move(tempSln, realSln);

        var tempConfig = Path.GetTempFileName();

        try
        {
            var args = new[] { realSln, "--config-file", tempConfig };
            var opts = CliOptions.Parse(args);

            Assert.Equal(Path.GetFullPath(tempConfig), opts.ConfigFile);
        }
        finally
        {
            if (File.Exists(realSln)) File.Delete(realSln);
            if (File.Exists(tempConfig)) File.Delete(tempConfig);
        }
    }

    [Fact]
    public void Parse_ConfigFileMissing_ThrowsFileNotFoundException()
    {
        var tempSln = Path.GetTempFileName();
        var realSln = Path.ChangeExtension(tempSln, ".sln");
        File.Move(tempSln, realSln);

        try
        {
            var args = new[] { realSln, "--config-file", "nonexistent-nuget.config" };
            Assert.Throws<FileNotFoundException>(() => CliOptions.Parse(args));
        }
        finally
        {
            if (File.Exists(realSln)) File.Delete(realSln);
        }
    }

    [Fact]
    public void Parse_DirectoryWithSingleSln_ResolvesPath()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "CliTest_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        var slnPath = Path.Combine(tempDir, "Single.sln");
        File.WriteAllText(slnPath, "");

        try
        {
            var opts = CliOptions.Parse(new[] { tempDir });
            Assert.Equal(slnPath, opts.SlnPath);
            Assert.False(opts.DryRun);
            Assert.EndsWith("vuln-fix-report.md", opts.ReportPath);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public void Parse_DirectoryWithMultipleSln_ThrowsInvalidOperationException()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "CliTestMulti_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        File.WriteAllText(Path.Combine(tempDir, "First.sln"), "");
        File.WriteAllText(Path.Combine(tempDir, "Second.sln"), "");

        try
        {
            Assert.Throws<InvalidOperationException>(() => CliOptions.Parse(new[] { tempDir }));
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public void Parse_DirectoryWithNoSln_ThrowsFileNotFoundException()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "CliTestZero_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        try
        {
            Assert.Throws<FileNotFoundException>(() => CliOptions.Parse(new[] { tempDir }));
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public void Parse_ConfigurationOptions_ParsedAndNormalizedCorrectly()
    {
        var tempSln = Path.GetTempFileName();
        var realSln = Path.ChangeExtension(tempSln, ".sln");
        File.Move(tempSln, realSln);

        try
        {
            Assert.Equal("Release", CliOptions.Parse(new[] { realSln }).Configuration);
            Assert.Equal("Debug", CliOptions.Parse(new[] { realSln, "-c", "debug" }).Configuration);
            Assert.Equal("Release", CliOptions.Parse(new[] { realSln, "--configuration", "release" }).Configuration);
            Assert.Equal("Debug", CliOptions.Parse(new[] { realSln, "--configuration=Debug" }).Configuration);
            Assert.Equal("Staging", CliOptions.Parse(new[] { realSln, "-c=Staging" }).Configuration);

            Assert.Throws<ArgumentException>(() => CliOptions.Parse(new[] { realSln, "-c" }));
            Assert.Throws<ArgumentException>(() => CliOptions.Parse(new[] { realSln, "--configuration=" }));
        }
        finally
        {
            if (File.Exists(realSln)) File.Delete(realSln);
        }
    }
}
