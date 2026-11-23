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
}
