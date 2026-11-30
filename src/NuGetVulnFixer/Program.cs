using System.Diagnostics;

namespace NuGetVulnFixer;

public static class Program
{
    public static async Task<int> Main(string[] args)
    {
        CliOptions options;
        try
        {
            options = CliOptions.Parse(args);
        }
        catch (HelpRequestedException)
        {
            PrintUsage();
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Error: {ex.Message}");
            return 1;
        }

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            Console.WriteLine();
            Console.WriteLine("Cancellation requested. Cleaning up...");
            cts.Cancel();
        };

        try
        {
            var totalSw = Stopwatch.StartNew();
            var logger = new ConsoleAppLogger(options.Verbose);
            logger.Debug("Init", "NuGetVulnFixer starting...");
            logger.Debug("Init", $"Target solution: '{options.SlnPath}'");
            logger.Debug("Init", $"Options: DryRun={options.DryRun}, SkipTests={options.SkipTests}, SkipTestProjects={options.SkipTestProjects}, SkipTestSolutions={options.SkipTestSolutions}, AllowMajor={options.AllowMajor}, Configuration={options.Configuration}");
            logger.Debug("Init", $"FixLevels: {(options.FixLevels != null && options.FixLevels.Count > 0 ? string.Join(", ", options.FixLevels.Select(l => l.ToCanonicalName())) : "All")}");
            logger.Debug("Init", $"ConfigFile: {(string.IsNullOrEmpty(options.ConfigFile) ? "(default)" : options.ConfigFile)}");
            logger.Debug("Init", $"ReportPath: '{options.ReportPath}'");

            var slnDir = Path.GetDirectoryName(options.SlnPath)!;
            var runner = new DotnetRunner(options.Verbose, logger: logger);
            var scanner = new VulnerabilityScanner(runner, logger: logger);
            var feedClient = new NuGetFeedClient(slnDir, options.ConfigFile, options.Verbose, logger: logger);
            var packageSearchResolver = new DotnetPackageSearchResolver(runner, logger: logger);
            var resolver = new NuGetVersionResolver(feedClient, packageSearchResolver, slnDir, options.ConfigFile, logger: logger);
            var dependencyGraph = new DependencyGraph(feedClient);
            var xmlPatcher = new XmlProjectPatcher();
            var outdatedResolver = new DotnetOutdatedPackageResolver(runner, logger: logger);

            var orchestrator = new FixOrchestrator(runner, scanner, resolver, dependencyGraph, xmlPatcher, outdatedResolver, packageSearchResolver, logger: logger);
            var summary = await orchestrator.RunAsync(options, cts.Token);

            logger.Debug("Report", "Fix orchestration completed. Generating summary and report...");
            PrintSummaryTable(summary);

            var reportWriter = new MarkdownReportWriter();
            var markdown = reportWriter.GenerateReport(summary);

            var reportDir = Path.GetDirectoryName(options.ReportPath);
            if (!string.IsNullOrEmpty(reportDir) && !Directory.Exists(reportDir))
            {
                Directory.CreateDirectory(reportDir);
            }
            logger.Debug("Report", $"Writing markdown report to '{options.ReportPath}'...");
            await File.WriteAllTextAsync(options.ReportPath, markdown, cts.Token);
            Console.WriteLine();
            Console.WriteLine($"Markdown report saved to: {options.ReportPath}");

            totalSw.Stop();
            var fixedCount = summary.Results.Count(r => r.Status == FixStatus.Fixed);
            var dryRunCount = summary.Results.Count(r => r.Status == FixStatus.DryRunPlanned);
            var failedCount = summary.Results.Count(r => r.Status is FixStatus.Failed or FixStatus.NoCompatibleFix);
            var skippedCount = summary.Results.Count(r => r.Status == FixStatus.Skipped);
            logger.Debug("Done", $"Finished in {totalSw.Elapsed.TotalSeconds:F2}s. Results: {fixedCount} fixed, {dryRunCount} planned, {failedCount} failed, {skippedCount} skipped.");

            bool hasFailures = summary.Results.Any(r => r.Status is FixStatus.Failed or FixStatus.NoCompatibleFix);
            return hasFailures ? 2 : 0;
        }
        catch (OperationCanceledException)
        {
            Console.Error.WriteLine();
            Console.Error.WriteLine("Execution was cancelled by the user.");
            return 130;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine();
            Console.Error.WriteLine($"Fatal error: {ex.Message}");
            return 1;
        }
    }

    private static void PrintUsage()
    {
        Console.WriteLine("Usage: nuget-vuln-fixer <path-to-sln> [--dry-run] [--skip-tests] [--skip-test-projects] [--skip-test-solutions] [--fix-levels <levels...>] [--config-file <path>] [-c|--configuration <config>] [--allow-major] [--report <path>] [--verbose]");
        Console.WriteLine();
        Console.WriteLine("Arguments:");
        Console.WriteLine("  <path-to-sln>                 Path to .sln file or directory containing exactly one .sln file.");
        Console.WriteLine("  --dry-run                     Compute change plan and generate report without modifying files.");
        Console.WriteLine("  --skip-tests                  Run only restore and build checks, skipping dotnet test.");
        Console.WriteLine("  --skip-test-projects          Skip applying fixes to test projects (.csproj).");
        Console.WriteLine("  --skip-test-solutions         Skip processing if solution contains test projects.");
        Console.WriteLine("  --fix-levels <levels...>      Only fix specified vulnerability levels (e.g. Critical High Moderate/Medium Low).");
        Console.WriteLine("  --config-file <path>          Path to custom nuget.config file to use for package sources.");
        Console.WriteLine("  -c, --configuration <config>  Build/test configuration for target solution (default: Release).");
        Console.WriteLine("  --allow-major                 Allow updating across major version boundaries.");
        Console.WriteLine("  --report <path>               Path for saving the Markdown report (default: ./vuln-fix-report.md).");
        Console.WriteLine("  --verbose                     Print detailed output of dotnet commands and loaded package feeds.");
    }

    private static void PrintSummaryTable(OrchestrationSummary summary)
    {
        Console.WriteLine();
        if (summary.Results.Count == 0)
        {
            Console.WriteLine("No vulnerable packages found in solution.");
            return;
        }

        Console.WriteLine("-----------------------------------------------------------------------------------------");
        Console.WriteLine(string.Format("{0,-32} | {1,-20} | {2,-14} | {3,-15}", "Package", "From -> To", "Strategy", "Result"));
        Console.WriteLine("---------------------------------+----------------------+----------------+---------------");

        foreach (var r in summary.Results)
        {
            var versions = r.ToVersion != null
                ? $"{r.FromVersion} -> {r.ToVersion}"
                : $"{r.FromVersion} -> (none)";

            var resultStr = r.Status.ToString();
            Console.WriteLine(string.Format(
                "{0,-32} | {1,-20} | {2,-14} | {3,-15}",
                Truncate(r.PackageId, 32),
                Truncate(versions, 20),
                r.Strategy.ToString(),
                resultStr));
        }

        Console.WriteLine("-----------------------------------------------------------------------------------------");
        Console.WriteLine();
        Console.WriteLine("Выбранные стратегии и причины:");
        Console.WriteLine("-----------------------------------------------------------------------------------------");

        foreach (var r in summary.Results)
        {
            var versions = r.ToVersion != null
                ? $"{r.FromVersion} -> {r.ToVersion}"
                : $"{r.FromVersion} -> (none)";

            Console.WriteLine($"• Пакет: {r.PackageId} ({versions})");
            Console.WriteLine($"  Для чего:   {StrategyExplainer.GetPurpose(r)}");
            Console.WriteLine($"  Стратегия: {StrategyExplainer.GetStrategyName(r.Strategy)} [{r.Status}]");
            Console.WriteLine($"  Причина:   {StrategyExplainer.GetReason(r)}");
            Console.WriteLine();
        }

        Console.WriteLine("-----------------------------------------------------------------------------------------");
    }

    private static string Truncate(string val, int maxLen)
    {
        if (val.Length <= maxLen) return val;
        return val[..(maxLen - 3)] + "...";
    }
}
