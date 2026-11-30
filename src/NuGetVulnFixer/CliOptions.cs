namespace NuGetVulnFixer;

public sealed record CliOptions(
    string SlnPath,
    bool DryRun = false,
    bool SkipTests = false,
    bool AllowMajor = false,
    string ReportPath = "",
    bool Verbose = false,
    IReadOnlySet<VulnerabilitySeverity>? FixLevels = null,
    bool SkipTestProjects = false,
    bool SkipTestSolutions = false,
    string ConfigFile = "",
    string Configuration = "Release")
{
    public static CliOptions Parse(string[] args)
    {
        if (args.Length == 0)
        {
            throw new ArgumentException("No arguments provided. Usage: nuget-vuln-fixer <path-to-sln> [--dry-run] [--skip-tests] [--skip-test-projects] [--skip-test-solutions] [--fix-levels <levels...>] [--config-file <path>] [-c|--configuration <config>] [--allow-major] [--report <path>] [--verbose]");
        }

        string? slnArg = null;
        bool dryRun = false;
        bool skipTests = false;
        bool allowMajor = false;
        string? reportPath = null;
        bool verbose = false;
        HashSet<VulnerabilitySeverity>? fixLevels = null;
        bool skipTestProjects = false;
        bool skipTestSolutions = false;
        string? configFile = null;
        string configuration = "Release";

        for (int i = 0; i < args.Length; i++)
        {
            var arg = args[i];
            if (arg is "-h" or "--help" or "-?")
            {
                throw new HelpRequestedException();
            }
            if (arg.Equals("--dry-run", StringComparison.OrdinalIgnoreCase))
            {
                dryRun = true;
            }
            else if (arg.Equals("--skip-tests", StringComparison.OrdinalIgnoreCase))
            {
                skipTests = true;
            }
            else if (arg.Equals("--skip-test-projects", StringComparison.OrdinalIgnoreCase) ||
                     arg.Equals("--skip-tests-projects", StringComparison.OrdinalIgnoreCase) ||
                     arg.Equals("--exclude-test-projects", StringComparison.OrdinalIgnoreCase))
            {
                skipTestProjects = true;
            }
            else if (arg.Equals("--skip-test-solutions", StringComparison.OrdinalIgnoreCase) ||
                     arg.Equals("--skip-tests-in-solutions", StringComparison.OrdinalIgnoreCase) ||
                     arg.Equals("--exclude-test-solutions", StringComparison.OrdinalIgnoreCase))
            {
                skipTestSolutions = true;
            }
            else if (arg.Equals("--allow-major", StringComparison.OrdinalIgnoreCase))
            {
                allowMajor = true;
            }
            else if (arg.Equals("--verbose", StringComparison.OrdinalIgnoreCase))
            {
                verbose = true;
            }
            else if (arg.Equals("--report", StringComparison.OrdinalIgnoreCase))
            {
                if (i + 1 >= args.Length || args[i + 1].StartsWith('-'))
                {
                    throw new ArgumentException("Option '--report' requires a path argument.");
                }
                reportPath = args[++i];
            }
            else if (arg.StartsWith("--report=", StringComparison.OrdinalIgnoreCase))
            {
                reportPath = arg["--report=".Length..];
            }
            else if (arg.Equals("--config-file", StringComparison.OrdinalIgnoreCase) ||
                     arg.Equals("--configfile", StringComparison.OrdinalIgnoreCase) ||
                     arg.Equals("--nuget-config", StringComparison.OrdinalIgnoreCase))
            {
                if (i + 1 >= args.Length || args[i + 1].StartsWith('-'))
                {
                    throw new ArgumentException($"Option '{arg}' requires a file path argument.");
                }
                configFile = args[++i];
            }
            else if (arg.StartsWith("--config-file=", StringComparison.OrdinalIgnoreCase))
            {
                configFile = arg["--config-file=".Length..];
            }
            else if (arg.StartsWith("--configfile=", StringComparison.OrdinalIgnoreCase))
            {
                configFile = arg["--configfile=".Length..];
            }
            else if (arg.StartsWith("--nuget-config=", StringComparison.OrdinalIgnoreCase))
            {
                configFile = arg["--nuget-config=".Length..];
            }
            else if (arg.Equals("--configuration", StringComparison.OrdinalIgnoreCase) ||
                     arg.Equals("-c", StringComparison.OrdinalIgnoreCase))
            {
                if (i + 1 >= args.Length || args[i + 1].StartsWith('-'))
                {
                    throw new ArgumentException($"Option '{arg}' requires a configuration argument (e.g. Release or Debug).");
                }
                configuration = NormalizeConfiguration(args[++i], arg);
            }
            else if (arg.StartsWith("--configuration=", StringComparison.OrdinalIgnoreCase))
            {
                configuration = NormalizeConfiguration(arg["--configuration=".Length..], "--configuration");
            }
            else if (arg.StartsWith("-c=", StringComparison.OrdinalIgnoreCase))
            {
                configuration = NormalizeConfiguration(arg["-c=".Length..], "-c");
            }
            else if (arg.Equals("--fix-levels", StringComparison.OrdinalIgnoreCase))
            {
                var tokens = new List<string>();
                while (i + 1 < args.Length && !args[i + 1].StartsWith('-'))
                {
                    var nextToken = args[i + 1];
                    if (nextToken.EndsWith(".sln", StringComparison.OrdinalIgnoreCase) || !IsSeverityToken(nextToken))
                    {
                        break;
                    }
                    tokens.Add(args[++i]);
                }
                if (tokens.Count == 0)
                {
                    throw new ArgumentException("Option '--fix-levels' requires at least one severity level.");
                }
                fixLevels ??= new HashSet<VulnerabilitySeverity>();
                foreach (var token in tokens)
                {
                    foreach (var sev in VulnerabilitySeverityParser.ParseMultiple(token))
                    {
                        fixLevels.Add(sev);
                    }
                }
            }
            else if (arg.StartsWith("--fix-levels=", StringComparison.OrdinalIgnoreCase))
            {
                var val = arg["--fix-levels=".Length..];
                if (string.IsNullOrWhiteSpace(val))
                {
                    throw new ArgumentException("Option '--fix-levels' requires at least one severity level.");
                }
                fixLevels ??= new HashSet<VulnerabilitySeverity>();
                foreach (var sev in VulnerabilitySeverityParser.ParseMultiple(val))
                {
                    fixLevels.Add(sev);
                }
            }
            else if (arg.StartsWith('-'))
            {
                throw new ArgumentException($"Unknown option: '{arg}'.");
            }
            else
            {
                if (slnArg != null)
                {
                    throw new ArgumentException($"Unexpected extra positional argument: '{arg}'.");
                }
                slnArg = arg;
            }
        }

        if (string.IsNullOrWhiteSpace(slnArg))
        {
            throw new ArgumentException("Path to .sln or directory containing .sln is required.");
        }

        string resolvedSlnPath;
        if (Directory.Exists(slnArg))
        {
            var slnFiles = Directory.GetFiles(slnArg, "*.sln", SearchOption.TopDirectoryOnly)
                .Where(f => !Path.GetFileName(f).StartsWith(".tmp_", StringComparison.OrdinalIgnoreCase))
                .ToArray();
            if (slnFiles.Length == 0)
            {
                throw new FileNotFoundException($"No .sln file found in directory '{slnArg}'.");
            }
            if (slnFiles.Length > 1)
            {
                var names = string.Join(", ", slnFiles.Select(Path.GetFileName));
                throw new InvalidOperationException($"Multiple .sln files found in directory '{slnArg}': {names}. Please specify the solution file explicitly.");
            }
            resolvedSlnPath = Path.GetFullPath(slnFiles[0]);
        }
        else if (File.Exists(slnArg))
        {
            if (!slnArg.EndsWith(".sln", StringComparison.OrdinalIgnoreCase))
            {
                throw new ArgumentException($"Specified file is not a .sln file: '{slnArg}'.");
            }
            resolvedSlnPath = Path.GetFullPath(slnArg);
        }
        else
        {
            throw new FileNotFoundException($"Solution file or directory not found: '{slnArg}'.");
        }

        reportPath = string.IsNullOrWhiteSpace(reportPath)
            ? Path.Combine(Directory.GetCurrentDirectory(), "vuln-fix-report.md")
            : Path.GetFullPath(reportPath);

        string resolvedConfigFile = "";
        if (!string.IsNullOrWhiteSpace(configFile))
        {
            if (!File.Exists(configFile))
            {
                throw new FileNotFoundException($"Specified NuGet config file not found: '{configFile}'.");
            }
            resolvedConfigFile = Path.GetFullPath(configFile);
        }

        return new CliOptions(
            resolvedSlnPath,
            dryRun,
            skipTests,
            allowMajor,
            reportPath,
            verbose,
            fixLevels,
            skipTestProjects,
            skipTestSolutions,
            resolvedConfigFile,
            configuration);
    }

    private static string NormalizeConfiguration(string value, string optionName)
    {
        var trimmed = value.Trim();
        if (string.IsNullOrWhiteSpace(trimmed) ||
            trimmed.Contains('"') ||
            trimmed.IndexOfAny(new[] { '\r', '\n' }) >= 0)
        {
            throw new ArgumentException($"Option '{optionName}' requires a valid non-empty configuration value.");
        }

        if (trimmed.Equals("Release", StringComparison.OrdinalIgnoreCase))
        {
            return "Release";
        }

        if (trimmed.Equals("Debug", StringComparison.OrdinalIgnoreCase))
        {
            return "Debug";
        }

        return trimmed;
    }

    private static bool IsSeverityToken(string token)
    {
        var parts = token.Split(new[] { ' ', ',', ';', '|' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        return parts.Length > 0 && parts.All(p => VulnerabilitySeverityParser.TryParse(p, out _));
    }
}

public sealed class HelpRequestedException : Exception { }
