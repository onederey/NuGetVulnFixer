using System.Text;
using Xunit;

namespace NuGetVulnFixer.Tests;

public class AppLoggerTests
{
    [Fact]
    public void ConsoleAppLogger_WhenVerboseIsFalse_LogsNothing()
    {
        var sb = new StringBuilder();
        using var writer = new StringWriter(sb);
        var logger = new ConsoleAppLogger(verbose: false, writer);

        logger.Debug("TestStage", "This should not be logged");

        Assert.Empty(sb.ToString());
    }

    [Fact]
    public void ConsoleAppLogger_WhenVerboseIsTrue_LogsFormattedToWriter()
    {
        var sb = new StringBuilder();
        using var writer = new StringWriter(sb);
        var logger = new ConsoleAppLogger(verbose: true, writer);

        logger.Debug("TestStage", "Testing debug message");

        var output = sb.ToString().TrimEnd();
        Assert.Contains("DEBUG", output);
        Assert.Contains("[TestStage]", output);
        Assert.Contains("Testing debug message", output);
    }

    [Fact]
    public void NullAppLogger_DoesNotThrowAndDoesNotLog()
    {
        var logger = NullAppLogger.Instance;
        Assert.False(logger.IsVerbose);
        logger.Debug("Stage", "Message");
    }

    [Fact]
    public async Task FixOrchestrator_WhenVerbose_EmitsDebugLogs()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "LoggerTest_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        try
        {
            var slnPath = Path.Combine(tempDir, "Test.sln");
            File.WriteAllText(slnPath, "");

            var runner = new TestDotnetRunner();
            // Preflight clean, restore, build
            runner.EnqueueSuccess();
            runner.EnqueueSuccess();
            runner.EnqueueSuccess();

            var scanner = new VulnerabilityScanner(runner);
            var feedClient = new TestNuGetPackageClient();
            var resolver = new NuGetVersionResolver(feedClient);
            var depGraph = new DependencyGraph(feedClient);
            var xmlPatcher = new XmlProjectPatcher();

            var sb = new StringBuilder();
            using var writer = new StringWriter(sb);
            var logger = new ConsoleAppLogger(verbose: true, writer);

            var orchestrator = new FixOrchestrator(runner, scanner, resolver, depGraph, xmlPatcher, logger: logger);
            var options = new CliOptions(slnPath, DryRun: true, SkipTests: true, Verbose: true);

            var summary = await orchestrator.RunAsync(options);

            var logs = sb.ToString();
            Assert.Contains("[Init]", logs);
            Assert.Contains("[Preflight]", logs);
            Assert.Contains("[Scan]", logs);
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }
}
