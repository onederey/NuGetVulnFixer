using System.Text.RegularExpressions;

namespace NuGetVulnFixer;

public sealed class SolutionSanitizer : IDisposable
{
    private static readonly Regex ProjectHeaderRegex = new(
        @"^Project\(""([^""]+)""\)\s*=\s*""([^""]+)""\s*,\s*""([^""]+)""\s*,\s*""([^""]+)""",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    public string EffectiveSlnPath { get; }
    public bool IsSanitized { get; }
    private readonly string? _tempSlnPath;

    private SolutionSanitizer(string effectiveSlnPath, bool isSanitized, string? tempSlnPath)
    {
        EffectiveSlnPath = effectiveSlnPath;
        IsSanitized = isSanitized;
        _tempSlnPath = tempSlnPath;
    }

    public static SolutionSanitizer Create(string slnPath)
    {
        if (!File.Exists(slnPath))
        {
            return new SolutionSanitizer(slnPath, false, null);
        }

        var text = File.ReadAllText(slnPath);
        if (!text.Contains(".shproj", StringComparison.OrdinalIgnoreCase))
        {
            return new SolutionSanitizer(slnPath, false, null);
        }

        var sanitizedContent = SanitizeSlnText(text);
        var slnDir = Path.GetDirectoryName(Path.GetFullPath(slnPath))!;
        var fileName = Path.GetFileNameWithoutExtension(slnPath);

        try
        {
            var staleTmpSlns = Directory.GetFiles(slnDir, $".tmp_{fileName}_*.sln");
            foreach (var stale in staleTmpSlns)
            {
                File.Delete(stale);
            }
        }
        catch
        {
        }

        var tempSlnPath = Path.Combine(slnDir, $".tmp_{fileName}_{Guid.NewGuid():N}.sln");

        File.WriteAllText(tempSlnPath, sanitizedContent);
        return new SolutionSanitizer(tempSlnPath, true, tempSlnPath);
    }

    public static string SanitizeSlnText(string slnText)
    {
        var lines = slnText.Split(new[] { "\r\n", "\r", "\n" }, StringSplitOptions.None);
        var shprojGuids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // First pass: identify shproj GUIDs
        bool insideShproj = false;
        foreach (var line in lines)
        {
            var match = ProjectHeaderRegex.Match(line.TrimStart());
            if (match.Success)
            {
                var typeGuid = match.Groups[1].Value.Trim();
                var projPath = match.Groups[3].Value.Trim();
                var projGuid = match.Groups[4].Value.Trim();

                if (projPath.EndsWith(".shproj", StringComparison.OrdinalIgnoreCase) ||
                    typeGuid.Equals("{D954291E-2A0B-460D-934E-DC6B0785DB48}", StringComparison.OrdinalIgnoreCase))
                {
                    shprojGuids.Add(projGuid);
                }
            }
        }

        if (shprojGuids.Count == 0)
        {
            return slnText;
        }

        // Second pass: filter out Project blocks and GlobalSection references
        var outputLines = new List<string>(lines.Length);
        insideShproj = false;

        foreach (var line in lines)
        {
            var trimmed = line.TrimStart();
            var match = ProjectHeaderRegex.Match(trimmed);

            if (match.Success)
            {
                var projPath = match.Groups[3].Value.Trim();
                var projGuid = match.Groups[4].Value.Trim();
                var typeGuid = match.Groups[1].Value.Trim();

                if (projPath.EndsWith(".shproj", StringComparison.OrdinalIgnoreCase) ||
                    typeGuid.Equals("{D954291E-2A0B-460D-934E-DC6B0785DB48}", StringComparison.OrdinalIgnoreCase) ||
                    shprojGuids.Contains(projGuid))
                {
                    insideShproj = true;
                    continue;
                }
            }

            if (insideShproj)
            {
                if (trimmed.Equals("EndProject", StringComparison.OrdinalIgnoreCase))
                {
                    insideShproj = false;
                }
                continue;
            }

            // Check if line references any removed shproj GUID
            bool referencesShproj = false;
            foreach (var guid in shprojGuids)
            {
                if (line.Contains(guid, StringComparison.OrdinalIgnoreCase))
                {
                    referencesShproj = true;
                    break;
                }
            }

            if (!referencesShproj)
            {
                outputLines.Add(line);
            }
        }

        var eol = slnText.Contains("\r\n") ? "\r\n" : "\n";
        return string.Join(eol, outputLines);
    }

    public void Dispose()
    {
        if (_tempSlnPath != null && File.Exists(_tempSlnPath))
        {
            try
            {
                File.Delete(_tempSlnPath);
            }
            catch
            {
            }
        }
    }
}
