namespace NuGetVulnFixer;

public interface IAppLogger
{
    bool IsVerbose { get; }
    void Debug(string stage, string message);
}

public sealed class ConsoleAppLogger : IAppLogger
{
    private readonly bool _verbose;
    private readonly TextWriter _writer;

    public ConsoleAppLogger(bool verbose, TextWriter? writer = null)
    {
        _verbose = verbose;
        _writer = writer ?? Console.Out;
    }

    public bool IsVerbose => _verbose;

    public void Debug(string stage, string message)
    {
        if (!_verbose) return;
        var time = DateTime.Now.ToString("HH:mm:ss");
        _writer.WriteLine($"[{time} DEBUG] [{stage}] {message}");
    }
}

public sealed class NullAppLogger : IAppLogger
{
    public static readonly NullAppLogger Instance = new();
    public bool IsVerbose => false;
    public void Debug(string stage, string message) { }
}
