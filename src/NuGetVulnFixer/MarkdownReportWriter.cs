using System.Text;

namespace NuGetVulnFixer;

public sealed class MarkdownReportWriter
{
    public string GenerateReport(OrchestrationSummary summary)
    {
        var sb = new StringBuilder();
        var slnName = Path.GetFileName(summary.SlnPath);
        var slnDir = Path.GetDirectoryName(summary.SlnPath)!;
        var modeStr = summary.IsDryRun ? "Dry-Run" : "Apply";

        sb.AppendLine($"# Отчёт об исправлении уязвимостей NuGet: `{slnName}`");
        sb.AppendLine();
        sb.AppendLine($"- **Дата и время:** {summary.Timestamp:yyyy-MM-dd HH:mm:ss zzz}");
        sb.AppendLine($"- **Режим работы:** `{modeStr}`");
        sb.AppendLine($"- **Файл решения:** `{summary.SlnPath}`");
        sb.AppendLine();

        if (summary.Results.Count == 0)
        {
            sb.AppendLine("## Сводка");
            sb.AppendLine();
            sb.AppendLine("Уязвимых NuGet-пакетов в решении не обнаружено. Все зависимости безопасны.");
            return sb.ToString();
        }

        var totalFound = summary.Results.Count;
        var fixedPackages = summary.Results
            .Where(r => r.Status is FixStatus.Fixed or FixStatus.DryRunPlanned)
            .ToList();
        var noFixPackages = summary.Results
            .Where(r => r.Status == FixStatus.NoCompatibleFix)
            .ToList();
        var failedPackages = summary.Results
            .Where(r => r.Status == FixStatus.Failed)
            .ToList();
        var skippedPackages = summary.Results
            .Where(r => r.Status == FixStatus.Skipped)
            .ToList();

        sb.AppendLine("## Сводка");
        sb.AppendLine();
        sb.AppendLine($"- **Найдено уязвимых пакетов:** {totalFound}");
        sb.AppendLine($"- **{(summary.IsDryRun ? "Запланировано к исправлению" : "Успешно исправлено")}:** {fixedPackages.Count}");
        sb.AppendLine($"- **Пропущено (нет совместимого фикса):** {noFixPackages.Count}");
        if (skippedPackages.Count > 0)
        {
            sb.AppendLine($"- **Пропущено (фильтры/тесты):** {skippedPackages.Count}");
        }
        sb.AppendLine($"- **Не удалось исправить:** {failedPackages.Count}");
        sb.AppendLine();

        if (fixedPackages.Count > 0)
        {
            var sectionTitle = summary.IsDryRun ? "План изменений (Dry-Run)" : "Исправленные пакеты";
            sb.AppendLine($"## {sectionTitle}");
            sb.AppendLine();
            sb.AppendLine("| Пакет | Было -> Стало | Тип | Стратегия | Уязвимости |");
            sb.AppendLine("| :--- | :--- | :--- | :--- | :--- |");

            foreach (var item in fixedPackages)
            {
                var pkgType = item.IsDirect ? "Direct" : "Transitive";
                var vulns = string.Join("<br/>", item.Advisories.Select(a =>
                    string.IsNullOrWhiteSpace(a.AdvisoryUrl)
                        ? a.Severity
                        : $"[{GetAdvisoryId(a.AdvisoryUrl)}]({a.AdvisoryUrl}) ({a.Severity})"));

                sb.AppendLine($"| `{item.PackageId}` | `{item.FromVersion}` → `{item.ToVersion}` | {pkgType} | `{item.Strategy}` | {vulns} |");
            }

            sb.AppendLine();
            sb.AppendLine("### Что изменено и почему");
            sb.AppendLine();

            foreach (var item in fixedPackages)
            {
                sb.AppendLine($"#### `{item.PackageId}` (`{item.FromVersion}` → `{item.ToVersion}`)");
                sb.AppendLine();
                sb.AppendLine($"- **Стратегия:** `{item.Strategy}`");

                if (!string.IsNullOrWhiteSpace(item.FallbackReason))
                {
                    var primaryName = item.IsDirect ? "прямого обновления пакета" : "обновления родительского пакета";
                    sb.AppendLine($"- **Причина перехода к резервному закреплению (ошибка {primaryName}):** {item.FallbackReason}");
                }

                sb.AppendLine("- **Закрытые advisory:**");
                foreach (var adv in item.Advisories)
                {
                    if (!string.IsNullOrWhiteSpace(adv.AdvisoryUrl))
                    {
                        sb.AppendLine($"  - [{adv.AdvisoryUrl}]({adv.AdvisoryUrl}) — уровень серьезности: **{adv.Severity}**");
                    }
                    else
                    {
                        sb.AppendLine($"  - Уровень серьезности: **{adv.Severity}**");
                    }
                }

                sb.AppendLine("- **Изменённые файлы:**");
                if (item.ModifiedFiles.Count > 0)
                {
                    foreach (var file in item.ModifiedFiles)
                    {
                        var rel = Path.GetRelativePath(slnDir, file).Replace('\\', '/');
                        sb.AppendLine($"  - `{rel}`");
                    }
                }
                else
                {
                    sb.AppendLine("  - *(Файлы не изменялись)*");
                }

                sb.AppendLine();
            }
        }

        if (noFixPackages.Count > 0 || failedPackages.Count > 0 || skippedPackages.Count > 0)
        {
            sb.AppendLine("## Требуют ручного разбора");
            sb.AppendLine();

            if (noFixPackages.Count > 0)
            {
                sb.AppendLine("### Нет совместимого автоматического исправления");
                sb.AppendLine();

                foreach (var item in noFixPackages)
                {
                    sb.AppendLine($"#### `{item.PackageId}` (текущая версия: `{item.FromVersion}`)");
                    sb.AppendLine($"- **Причина:** {item.SkipReason ?? "Совместимая версия не найдена."}");
                    sb.AppendLine("- **Затронутые проекты:**");
                    foreach (var proj in item.AffectedProjects)
                    {
                        var rel = Path.GetRelativePath(slnDir, proj).Replace('\\', '/');
                        sb.AppendLine($"  - `{rel}`");
                    }
                    sb.AppendLine("- **Advisory:**");
                    foreach (var adv in item.Advisories)
                    {
                        sb.AppendLine($"  - [{adv.AdvisoryUrl}]({adv.AdvisoryUrl}) ({adv.Severity})");
                    }
                    sb.AppendLine();
                }
            }

            if (skippedPackages.Count > 0)
            {
                sb.AppendLine("### Пропущено согласно параметрам запуска");
                sb.AppendLine();

                foreach (var item in skippedPackages)
                {
                    sb.AppendLine($"#### `{item.PackageId}` (текущая версия: `{item.FromVersion}`)");
                    sb.AppendLine($"- **Причина пропуска:** {item.SkipReason ?? "Пропущено в соответствии с фильтрами."}");
                    sb.AppendLine("- **Затронутые проекты:**");
                    foreach (var proj in item.AffectedProjects)
                    {
                        var rel = Path.GetRelativePath(slnDir, proj).Replace('\\', '/');
                        sb.AppendLine($"  - `{rel}`");
                    }
                    sb.AppendLine("- **Advisory:**");
                    foreach (var adv in item.Advisories)
                    {
                        sb.AppendLine($"  - [{adv.AdvisoryUrl}]({adv.AdvisoryUrl}) ({adv.Severity})");
                    }
                    sb.AppendLine();
                }
            }

            if (failedPackages.Count > 0)
            {
                sb.AppendLine("### Не удалось исправить автоматически (ошибки валидации)");
                sb.AppendLine();

                foreach (var item in failedPackages)
                {
                    var primaryName = item.IsDirect ? "Прямое обновление" : "Обновление родительского пакета";
                    sb.AppendLine($"#### `{item.PackageId}` (попытка обновления до: `{item.ToVersion}`)");
                    sb.AppendLine($"- **Основная стратегия ({primaryName}):** {item.Attempt1FailureReason ?? "Неприменимо или пропущено"}");
                    sb.AppendLine($"- **Резервная стратегия (закрепление версии / Pinning):** {item.Attempt2FailureReason ?? "Ошибка валидации"}");
                    sb.AppendLine("- **Затронутые проекты:**");
                    foreach (var proj in item.AffectedProjects)
                    {
                        var rel = Path.GetRelativePath(slnDir, proj).Replace('\\', '/');
                        sb.AppendLine($"  - `{rel}`");
                    }
                    sb.AppendLine("- **Advisory:**");
                    foreach (var adv in item.Advisories)
                    {
                        sb.AppendLine($"  - [{adv.AdvisoryUrl}]({adv.AdvisoryUrl}) ({adv.Severity})");
                    }
                    sb.AppendLine();
                }
            }
        }

        return sb.ToString();
    }

    private static string GetAdvisoryId(string url)
    {
        if (Uri.TryCreate(url, UriKind.Absolute, out var uri))
        {
            var segment = uri.Segments.LastOrDefault()?.Trim('/');
            if (!string.IsNullOrEmpty(segment))
            {
                return segment;
            }
        }
        return url;
    }
}
