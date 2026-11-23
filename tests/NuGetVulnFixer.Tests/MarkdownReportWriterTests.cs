using NuGet.Versioning;
using Xunit;

namespace NuGetVulnFixer.Tests;

public class MarkdownReportWriterTests
{
    [Fact]
    public void EmptyRun_GeneratesConfirmationMarkdown()
    {
        var summary = new OrchestrationSummary(
            "E:/repos/MySolution/MySolution.sln",
            DateTimeOffset.Parse("2026-11-23T12:00:00+03:00"),
            IsDryRun: false,
            Results: Array.Empty<PackageFixResult>());

        var writer = new MarkdownReportWriter();
        var md = writer.GenerateReport(summary);

        Assert.Contains("MySolution.sln", md);
        Assert.Contains("Уязвимых NuGet-пакетов в решении не обнаружено", md);
    }

    [Fact]
    public void MixedRun_GeneratesComprehensiveReportWithAllSections()
    {
        var results = new List<PackageFixResult>
        {
            new(
                PackageId: "Direct.Lib",
                FromVersion: NuGetVersion.Parse("1.0.0"),
                ToVersion: NuGetVersion.Parse("1.0.5"),
                IsDirect: true,
                Status: FixStatus.Fixed,
                Strategy: FixStrategy.DirectUpdate,
                Advisories: new[] { new VulnerabilityAdvisory("High", "https://github.com/advisories/GHSA-1111") },
                AffectedProjects: new[] { "E:/repos/MySolution/src/App/App.csproj" },
                ModifiedFiles: new[] { "E:/repos/MySolution/src/App/App.csproj" },
                FallbackReason: null,
                Attempt1FailureReason: null,
                Attempt2FailureReason: null,
                SkipReason: null),

            new(
                PackageId: "Transitive.Lib",
                FromVersion: NuGetVersion.Parse("2.0.0"),
                ToVersion: NuGetVersion.Parse("2.1.0"),
                IsDirect: false,
                Status: FixStatus.Fixed,
                Strategy: FixStrategy.CpmPin,
                Advisories: new[] { new VulnerabilityAdvisory("Critical", "https://github.com/advisories/GHSA-2222") },
                AffectedProjects: new[] { "E:/repos/MySolution/src/App/App.csproj" },
                ModifiedFiles: new[] { "E:/repos/MySolution/Directory.Packages.props" },
                FallbackReason: "Parent update failed dotnet test with assertion error",
                Attempt1FailureReason: null,
                Attempt2FailureReason: null,
                SkipReason: null),

            new(
                PackageId: "Legacy.OnlyNextMajor",
                FromVersion: NuGetVersion.Parse("3.0.0"),
                ToVersion: null,
                IsDirect: true,
                Status: FixStatus.NoCompatibleFix,
                Strategy: FixStrategy.None,
                Advisories: new[] { new VulnerabilityAdvisory("Moderate", "https://github.com/advisories/GHSA-3333") },
                AffectedProjects: new[] { "E:/repos/MySolution/src/App/App.csproj" },
                ModifiedFiles: Array.Empty<string>(),
                FallbackReason: null,
                Attempt1FailureReason: null,
                Attempt2FailureReason: null,
                SkipReason: "Fix exists in next major version (found in 4.x), but --allow-major was not specified."),

            new(
                PackageId: "Broken.Lib",
                FromVersion: NuGetVersion.Parse("5.0.0"),
                ToVersion: NuGetVersion.Parse("5.0.1"),
                IsDirect: true,
                Status: FixStatus.Failed,
                Strategy: FixStrategy.None,
                Advisories: new[] { new VulnerabilityAdvisory("Low", "https://github.com/advisories/GHSA-4444") },
                AffectedProjects: new[] { "E:/repos/MySolution/src/App/App.csproj" },
                ModifiedFiles: Array.Empty<string>(),
                FallbackReason: null,
                Attempt1FailureReason: "dotnet build failed: error NU1107: Version conflict",
                Attempt2FailureReason: "dotnet build failed: error CS0246: Type not found",
                SkipReason: null)
        };

        var summary = new OrchestrationSummary(
            "E:/repos/MySolution/MySolution.sln",
            DateTimeOffset.Parse("2026-11-23T12:00:00+03:00"),
            IsDryRun: false,
            Results: results);

        var writer = new MarkdownReportWriter();
        var md = writer.GenerateReport(summary);

        // Check header and counters
        Assert.Contains("MySolution.sln", md);
        Assert.Contains("Найдено уязвимых пакетов:** 4", md);
        Assert.Contains("Успешно исправлено:** 2", md);
        Assert.Contains("Пропущено (нет совместимого фикса):** 1", md);
        Assert.Contains("Не удалось исправить:** 1", md);

        // Check table
        Assert.Contains("Direct.Lib", md);
        Assert.Contains("DirectUpdate", md);
        Assert.Contains("Transitive.Lib", md);
        Assert.Contains("CpmPin", md);

        // Check details
        Assert.Contains("Parent update failed dotnet test with assertion error", md);
        Assert.Contains("src/App/App.csproj", md);
        Assert.Contains("Directory.Packages.props", md);

        // Check manual attention section
        Assert.Contains("Требуют ручного разбора", md);
        Assert.Contains("Legacy.OnlyNextMajor", md);
        Assert.Contains("--allow-major was not specified", md);
        Assert.Contains("Broken.Lib", md);
        Assert.Contains("NU1107", md);
        Assert.Contains("CS0246", md);
        Assert.Contains("Основная стратегия (Прямое обновление):", md);
        Assert.Contains("Резервная стратегия (закрепление версии / Pinning):", md);
        Assert.DoesNotContain("Попытка 1 (Минимальное обновление)", md);
        Assert.DoesNotContain("Попытка 2 (Pinning)", md);
    }

    [Fact]
    public void SkippedPackages_ReportedInSummaryAndDetails()
    {
        var results = new List<PackageFixResult>
        {
            new(
                PackageId: "Skipped.Lib",
                FromVersion: NuGetVersion.Parse("1.0.0"),
                ToVersion: null,
                IsDirect: true,
                Status: FixStatus.Skipped,
                Strategy: FixStrategy.None,
                Advisories: new[] { new VulnerabilityAdvisory("Low", "https://github.com/advisories/GHSA-low") },
                AffectedProjects: new[] { "E:/repos/MySolution/src/App/App.csproj" },
                ModifiedFiles: Array.Empty<string>(),
                FallbackReason: null,
                Attempt1FailureReason: null,
                Attempt2FailureReason: null,
                SkipReason: "Уровень уязвимости (Low) не входит в указанный список --fix-levels (Critical, High).")
        };

        var summary = new OrchestrationSummary(
            "E:/repos/MySolution/MySolution.sln",
            DateTimeOffset.Parse("2026-11-23T12:00:00+03:00"),
            IsDryRun: false,
            Results: results);

        var writer = new MarkdownReportWriter();
        var md = writer.GenerateReport(summary);

        Assert.Contains("Пропущено (фильтры/тесты):** 1", md);
        Assert.Contains("Пропущено согласно параметрам запуска", md);
        Assert.Contains("Skipped.Lib", md);
        Assert.Contains("не входит в указанный список --fix-levels", md);
    }
}
