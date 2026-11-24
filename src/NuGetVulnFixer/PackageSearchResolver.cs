using System.Text.Json;
using NuGet.Versioning;

namespace NuGetVulnFixer;

public interface IPackageSearchResolver
{
    Task<IReadOnlyList<NuGetVersion>> SearchPackageVersionsAsync(
        string packageId,
        string workingDirectory,
        string configFile = "",
        CancellationToken cancellationToken = default);
}

public sealed class DotnetPackageSearchResolver(IDotnetRunner runner, IAppLogger? logger = null) : IPackageSearchResolver
{
    private readonly IAppLogger _logger = logger ?? NullAppLogger.Instance;

    public async Task<IReadOnlyList<NuGetVersion>> SearchPackageVersionsAsync(
        string packageId,
        string workingDirectory,
        string configFile = "",
        CancellationToken cancellationToken = default)
    {
        var configArg = !string.IsNullOrWhiteSpace(configFile) ? $" --configfile \"{configFile}\"" : "";
        var args = $"package search \"{packageId}\" --exact-match --format json{configArg}";
        _logger.Debug("Search", $"Searching versions via dotnet package search for '{packageId}'...");

        try
        {
            var result = await runner.RunAsync(workingDirectory, args, cancellationToken);
            if (!result.Success && string.IsNullOrWhiteSpace(result.StandardOutput))
            {
                _logger.Debug("Search", $"dotnet package search for '{packageId}' returned no output.");
                return Array.Empty<NuGetVersion>();
            }

            var versions = ParsePackageSearchJson(result.StandardOutput, packageId);
            _logger.Debug("Search", $"dotnet package search found {versions.Count} version(s) for '{packageId}'.");
            return versions;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.Debug("Search", $"dotnet package search failed for '{packageId}': {ex.Message}");
            return Array.Empty<NuGetVersion>();
        }
    }

    public static IReadOnlyList<NuGetVersion> ParsePackageSearchJson(string jsonText, string packageId)
    {
        var versions = new HashSet<NuGetVersion>();
        if (string.IsNullOrWhiteSpace(jsonText)) return Array.Empty<NuGetVersion>();

        var startIdx = jsonText.IndexOf('{');
        var endIdx = jsonText.LastIndexOf('}');
        if (startIdx < 0 || endIdx <= startIdx) return Array.Empty<NuGetVersion>();

        var trimmedJson = jsonText.Substring(startIdx, endIdx - startIdx + 1);
        try
        {
            using var doc = JsonDocument.Parse(trimmedJson);
            if (doc.RootElement.TryGetProperty("searchResult", out var resultsElem) &&
                resultsElem.ValueKind == JsonValueKind.Array)
            {
                foreach (var sourceElem in resultsElem.EnumerateArray())
                {
                    if (sourceElem.TryGetProperty("packages", out var packagesElem) &&
                        packagesElem.ValueKind == JsonValueKind.Array)
                    {
                        foreach (var pkgElem in packagesElem.EnumerateArray())
                        {
                            var id = pkgElem.TryGetProperty("id", out var idProp) ? idProp.GetString() : null;
                            if (!string.Equals(id, packageId, StringComparison.OrdinalIgnoreCase)) continue;

                            var verStr = pkgElem.TryGetProperty("version", out var vProp) ? vProp.GetString() : null;
                            if (!string.IsNullOrWhiteSpace(verStr) && NuGetVersion.TryParse(verStr, out var v))
                            {
                                versions.Add(v);
                            }
                        }
                    }
                }
            }
        }
        catch
        {
        }

        return versions.OrderBy(v => v).ToList();
    }
}
