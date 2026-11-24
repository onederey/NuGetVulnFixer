using System.Text.RegularExpressions;

namespace NuGetVulnFixer;

public static class TestProjectDetector
{
    public static bool IsTestProject(string projectPath, string? slnDir = null)
    {
        if (string.IsNullOrWhiteSpace(projectPath)) return false;

        var fileName = Path.GetFileName(projectPath);
        var dirName = Path.GetDirectoryName(projectPath) ?? "";

        // 1. Check csproj content if file exists
        if (File.Exists(projectPath))
        {
            try
            {
                var content = File.ReadAllText(projectPath);

                // Explicit IsTestProject property
                var isTestMatch = Regex.Match(content, @"<IsTestProject[^>]*>\s*(true|false)\s*</IsTestProject>", RegexOptions.IgnoreCase);
                if (isTestMatch.Success)
                {
                    return bool.Parse(isTestMatch.Groups[1].Value);
                }

                // Check Sdk attribute
                if (content.Contains("MSTest.Sdk", StringComparison.OrdinalIgnoreCase) ||
                    content.Contains("Microsoft.NET.Test.Sdk", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }

                // Check common test packages
                if (content.Contains("xunit", StringComparison.OrdinalIgnoreCase) ||
                    content.Contains("NUnit", StringComparison.OrdinalIgnoreCase) ||
                    content.Contains("MSTest.TestFramework", StringComparison.OrdinalIgnoreCase) ||
                    content.Contains("MSTest.TestAdapter", StringComparison.OrdinalIgnoreCase) ||
                    content.Contains("Microsoft.Testing.Platform", StringComparison.OrdinalIgnoreCase) ||
                    content.Contains("coverlet.collector", StringComparison.OrdinalIgnoreCase) ||
                    content.Contains("TUnit", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            catch
            {
                // If reading fails, fall through to filename and directory heuristics
            }
        }

        // 2. Check file name patterns
        var lowerFile = fileName.ToLowerInvariant();
        if (lowerFile.EndsWith(".tests.csproj") ||
            lowerFile.EndsWith(".test.csproj") ||
            lowerFile.EndsWith("tests.csproj") ||
            lowerFile.EndsWith("test.csproj") ||
            lowerFile.Contains(".unittests.") ||
            lowerFile.Contains(".integrationtests.") ||
            lowerFile.Contains(".functionaltests.") ||
            lowerFile.Contains(".specs."))
        {
            return true;
        }

        // 3. Check directory structure (e.g. /tests/, /test/, /specs/) relative to solution or immediate parents
        string relativeDir;
        if (!string.IsNullOrEmpty(slnDir))
        {
            relativeDir = Path.GetRelativePath(slnDir, dirName);
        }
        else
        {
            // Take at most the last 3 directory segments (e.g. ".../tests/UnitTests") to avoid false positives
            // from upper-level path segments such as "C:\test\repo" or "/home/runner/work/tests/app"
            var allSegs = dirName.Replace('\\', '/').Split('/', StringSplitOptions.RemoveEmptyEntries);
            var takeCount = Math.Min(3, allSegs.Length);
            relativeDir = string.Join('/', allSegs.TakeLast(takeCount));
        }

        var normalizedDir = relativeDir.Replace('\\', '/').ToLowerInvariant();
        var dirSegments = normalizedDir.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (dirSegments.Any(s => s is "test" or "tests" or "testing" or "specs"))
        {
            return true;
        }

        return false;
    }
}

public static class SolutionProjectExtractor
{
    private static readonly Regex ProjectLineRegex = new(
        @"^Project\(""[^""]+""\)\s*=\s*""[^""]+""\s*,\s*""([^""]+\.csproj)""",
        RegexOptions.Compiled | RegexOptions.CultureInvariant | RegexOptions.Multiline | RegexOptions.IgnoreCase);

    public static IReadOnlyList<string> GetProjectPaths(string slnText, string slnDir)
    {
        var matches = ProjectLineRegex.Matches(slnText);
        var paths = new List<string>();
        foreach (Match match in matches)
        {
            var relativePath = match.Groups[1].Value.Trim();
            var fullPath = Path.IsPathRooted(relativePath)
                ? Path.GetFullPath(relativePath)
                : Path.GetFullPath(Path.Combine(slnDir, relativePath));
            paths.Add(fullPath);
        }
        return paths;
    }
}
