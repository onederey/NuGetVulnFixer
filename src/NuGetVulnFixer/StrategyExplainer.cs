namespace NuGetVulnFixer;

public static class StrategyExplainer
{
    public static string GetStrategyName(FixStrategy strategy) => strategy switch
    {
        FixStrategy.DirectUpdate => "DirectUpdate (Прямое обновление пакета)",
        FixStrategy.ParentUpdate => "ParentUpdate (Обновление родительского пакета)",
        FixStrategy.CpmPin => "CpmPin (Централизованное закрепление через CPM)",
        FixStrategy.CsprojPin => "CsprojPin (Явное закрепление через PackageReference в .csproj)",
        FixStrategy.None => "None (Стратегия не применялась)",
        _ => strategy.ToString()
    };

    public static string GetPurpose(PackageFixResult result)
    {
        var severities = result.Advisories.Select(a => a.Severity).Distinct().ToList();
        var sevStr = severities.Count > 0 ? string.Join(", ", severities) : "Unknown";
        var typeStr = result.IsDirect ? "прямая зависимость" : "транзитивная зависимость";
        return $"Устранение уязвимостей [{sevStr}] ({typeStr})";
    }

    public static string GetReason(PackageFixResult result)
    {
        switch (result.Status)
        {
            case FixStatus.Fixed:
            case FixStatus.DryRunPlanned:
                switch (result.Strategy)
                {
                    case FixStrategy.DirectUpdate:
                        return $"Прямая зависимость проекта; успешно обновлена до безопасной версии {result.ToVersion}.";

                    case FixStrategy.ParentUpdate:
                        if (!string.IsNullOrWhiteSpace(result.SkipReason))
                        {
                            return result.SkipReason;
                        }
                        return $"Транзитивная зависимость; успешно разрешена через каскадное обновление родительского пакета до безопасной версии {result.ToVersion} без прямого закрепления.";

                    case FixStrategy.CpmPin:
                        if (!string.IsNullOrWhiteSpace(result.FallbackReason))
                        {
                            var primaryName = result.IsDirect ? "прямого обновления пакета" : "обновления родительского пакета";
                            return $"Основная стратегия ({primaryName}) не сработала: {result.FallbackReason}. Применено надежное резервное закрепление транзитивной версии (CentralPackageTransitivePinning) в Directory.Packages.props.";
                        }
                        return "Транзитивная зависимость в решении с Central Package Management (CPM); применено централизованное закрепление версии в Directory.Packages.props.";

                    case FixStrategy.CsprojPin:
                        if (!string.IsNullOrWhiteSpace(result.FallbackReason))
                        {
                            return $"Основная стратегия (обновление родительского пакета) не сработала: {result.FallbackReason}. Применено надежное резервное закрепление: добавлен прямой PackageReference в файл(ы) проекта.";
                        }
                        return "Транзитивная зависимость в решении без CPM; применено прямое закрепление через PackageReference в файле проекта.";

                    default:
                        return "Исправление успешно запланировано или применено.";
                }

            case FixStatus.NoCompatibleFix:
                return result.SkipReason ?? "Совместимая безопасная версия не найдена в настроенных NuGet-источниках.";

            case FixStatus.Skipped:
                return result.SkipReason ?? "Пропущено в соответствии с параметрами фильтрации запуска.";

            case FixStatus.Failed:
                var primaryStrategy = result.IsDirect ? "Прямое обновление пакета" : "Обновление родительского пакета";
                var part1 = result.Attempt1FailureReason ?? "Неприменимо или пропущено";
                var part2 = result.Attempt2FailureReason ?? "Ошибка валидации";
                return $"Не удалось применить автоматическое исправление:{Environment.NewLine}    - Основная стратегия ({primaryStrategy}): {part1}{Environment.NewLine}    - Резервная стратегия (закрепление версии / Pinning): {part2}";

            default:
                return "Статус неизвестен.";
        }
    }
}
