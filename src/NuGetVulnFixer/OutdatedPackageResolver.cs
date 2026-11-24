using System.Text.Json;
using NuGet.Versioning;

namespace NuGetVulnFixer;

public interface IOutdatedPackageResolver
{
    Task<IReadOnlyDictionary<string, NuGetVersion>> GetOutdatedPackagesAsync(
        string slnPath,
        bool allowMajor,
        string configFile = "",
        CancellationToken cancellationToken = default);
}

public sealed class DotnetOutdatedPackageResolver(IDotnetRunner runner, IAppLogger? logger = null) : IOutdatedPackageResolver
{
    private readonly IAppLogger _logger = logger ?? NullAppLogger.Instance;

    public async Task<IReadOnlyDictionary<string, NuGetVersion>> GetOutdatedPackagesAsync(
        string slnPath,
        bool allowMajor,
        string configFile = "",
        CancellationToken cancellationToken = default)
    {
        var workingDir = Path.GetDirectoryName(slnPath)!;
        var minorFlag = allowMajor ? "" : " --highest-minor";
        var configArg = !string.IsNullOrWhiteSpace(configFile) ? $" --configfile \"{configFile}\"" : "";
        var args = $"list \"{slnPath}\" package --outdated{minorFlag} --include-transitive --format json{configArg}";
        _logger.Debug("Outdated", $"Checking outdated packages across solution (allowMajor: {allowMajor})...");

        var result = await runner.RunAsync(workingDir, args, cancellationToken);
        if (!result.Success && string.IsNullOrWhiteSpace(result.StandardOutput))
        {
            _logger.Debug("Outdated", "No output from 'dotnet list package --outdated'.");
            return new Dictionary<string, NuGetVersion>(StringComparer.OrdinalIgnoreCase);
        }

        var dict = ParseOutdatedJson(result.StandardOutput);
        _logger.Debug("Outdated", $"Parsed {dict.Count} outdated package(s).");
        return dict;
    }

    public static IReadOnlyDictionary<string, NuGetVersion> ParseOutdatedJson(string jsonText)
    {
        var dict = new Dictionary<string, NuGetVersion>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(jsonText)) return dict;

        var startIdx = jsonText.IndexOf('{');
        var endIdx = jsonText.LastIndexOf('}');
        if (startIdx < 0 || endIdx <= startIdx)
        {
            return dict;
        }

        var trimmedJson = jsonText.Substring(startIdx, endIdx - startIdx + 1);
        try
        {
            using var doc = JsonDocument.Parse(trimmedJson);
            if (!doc.RootElement.TryGetProperty("projects", out var projectsElem) ||
                projectsElem.ValueKind != JsonValueKind.Array)
            {
                return dict;
            }

            foreach (var projectElem in projectsElem.EnumerateArray())
            {
                if (!projectElem.TryGetProperty("frameworks", out var frameworksElem) ||
                    frameworksElem.ValueKind != JsonValueKind.Array)
                {
                    continue;
                }

                foreach (var frameworkElem in frameworksElem.EnumerateArray())
                {
                    void ExtractPackages(JsonElement elem)
                    {
                        foreach (var pkgElem in elem.EnumerateArray())
                        {
                            var id = pkgElem.TryGetProperty("id", out var idProp) ? idProp.GetString() : null;
                            if (string.IsNullOrWhiteSpace(id)) continue;

                            var latestVerStr = pkgElem.TryGetProperty("latestVersion", out var latestProp) ? latestProp.GetString() : null;
                            if (string.IsNullOrWhiteSpace(latestVerStr)) continue;

                            if (NuGetVersion.TryParse(latestVerStr, out var latestVer))
                            {
                                if (!dict.TryGetValue(id, out var existingVer) || latestVer > existingVer)
                                {
                                    dict[id] = latestVer;
                                }
                            }
                        }
                    }

                    if (frameworkElem.TryGetProperty("topLevelPackages", out var topLevelElem) &&
                        topLevelElem.ValueKind == JsonValueKind.Array)
                    {
                        ExtractPackages(topLevelElem);
                    }

                    if (frameworkElem.TryGetProperty("transitivePackages", out var transitiveElem) &&
                        transitiveElem.ValueKind == JsonValueKind.Array)
                    {
                        ExtractPackages(transitiveElem);
                    }
                }
            }
        }
        catch
        {
            // If parsing fails, return whatever has been collected
        }

        return dict;
    }
}
