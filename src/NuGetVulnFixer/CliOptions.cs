namespace NuGetVulnFixer;

public sealed record CliOptions(
    string SlnPath,
    bool DryRun = false,
    bool SkipTests = false,
    bool AllowMajor = false,
    string ReportPath = "",
    bool Verbose = false)
{
    public static CliOptions Parse(string[] args)
    {
        if (args.Length == 0)
        {
            throw new ArgumentException("No arguments provided. Usage: nuget-vuln-fixer <path-to-sln> [--dry-run] [--skip-tests] [--allow-major] [--report <path>] [--verbose]");
        }

        string? slnArg = null;
        bool dryRun = false;
        bool skipTests = false;
        bool allowMajor = false;
        string? reportPath = null;
        bool verbose = false;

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
            var slnFiles = Directory.GetFiles(slnArg, "*.sln", SearchOption.TopDirectoryOnly);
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

        return new CliOptions(resolvedSlnPath, dryRun, skipTests, allowMajor, reportPath, verbose);
    }
}

public sealed class HelpRequestedException : Exception { }
