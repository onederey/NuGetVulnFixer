using System.Diagnostics;
using System.Text;

namespace NuGetVulnFixer;

public sealed record ProcessResult(int ExitCode, string StandardOutput, string StandardError, bool TimedOut = false)
{
    public bool Success => ExitCode == 0 && !TimedOut;
}

public interface IDotnetRunner
{
    Task<ProcessResult> RunAsync(string workingDirectory, string arguments, CancellationToken cancellationToken = default);
}

public sealed class DotnetRunner(bool verbose = false, TimeSpan? timeout = null) : IDotnetRunner
{
    private readonly TimeSpan _timeout = timeout ?? TimeSpan.FromMinutes(5);

    public async Task<ProcessResult> RunAsync(string workingDirectory, string arguments, CancellationToken cancellationToken = default)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(_timeout);

        var psi = new ProcessStartInfo
        {
            FileName = "dotnet",
            Arguments = arguments,
            WorkingDirectory = workingDirectory,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };

        using var process = new Process { StartInfo = psi };
        var stdoutBuilder = new StringBuilder();
        var stderrBuilder = new StringBuilder();

        try
        {
            process.Start();

            var stdoutTask = ReadStreamAsync(process.StandardOutput, stdoutBuilder, isError: false, cts.Token);
            var stderrTask = ReadStreamAsync(process.StandardError, stderrBuilder, isError: true, cts.Token);

            await Task.WhenAll(stdoutTask, stderrTask, process.WaitForExitAsync(cts.Token));

            return new ProcessResult(process.ExitCode, stdoutBuilder.ToString(), stderrBuilder.ToString(), TimedOut: false);
        }
        catch (OperationCanceledException)
        {
            try
            {
                process.Kill(entireProcessTree: true);
            }
            catch
            {
            }

            if (cancellationToken.IsCancellationRequested)
            {
                throw;
            }

            return new ProcessResult(-1, stdoutBuilder.ToString(), stderrBuilder.ToString(), TimedOut: true);
        }
    }

    private async Task ReadStreamAsync(StreamReader reader, StringBuilder sb, bool isError, CancellationToken ct)
    {
        while (await reader.ReadLineAsync(ct) is { } line)
        {
            lock (sb)
            {
                sb.AppendLine(line);
            }
            if (verbose)
            {
                if (isError)
                {
                    Console.Error.WriteLine(line);
                }
                else
                {
                    Console.WriteLine(line);
                }
            }
        }
    }
}
