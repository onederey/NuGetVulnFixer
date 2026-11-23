using Xunit;

namespace NuGetVulnFixer.Tests;

public class SolutionSanitizerTests
{
    [Fact]
    public void SanitizeSlnText_WithShproj_RemovesShprojAndConfigurations()
    {
        var originalSln = string.Join("\r\n", new[]
        {
            "Microsoft Visual Studio Solution File, Format Version 12.00",
            "# Visual Studio Version 17",
            "Project(\"{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}\") = \"App\", \"App\\App.csproj\", \"{11111111-1111-1111-1111-111111111111}\"",
            "EndProject",
            "Project(\"{D954291E-2A0B-460D-934E-DC6B0785DB48}\") = \"WebApi\", \"WebApi\\WebApi.shproj\", \"{22222222-2222-2222-2222-222222222222}\"",
            "EndProject",
            "Global",
            "\tGlobalSection(SolutionConfigurationPlatforms) = preSolution",
            "\t\tDebug|Any CPU = Debug|Any CPU",
            "\tEndGlobalSection",
            "\tGlobalSection(ProjectConfigurationPlatforms) = postSolution",
            "\t\t{11111111-1111-1111-1111-111111111111}.Debug|Any CPU.ActiveCfg = Debug|Any CPU",
            "\t\t{11111111-1111-1111-1111-111111111111}.Debug|Any CPU.Build.0 = Debug|Any CPU",
            "\t\t{22222222-2222-2222-2222-222222222222}.Debug|Any CPU.ActiveCfg = Debug|Any CPU",
            "\tEndGlobalSection",
            "EndGlobal"
        });

        var sanitized = SolutionSanitizer.SanitizeSlnText(originalSln);

        Assert.DoesNotContain("WebApi.shproj", sanitized);
        Assert.DoesNotContain("{22222222-2222-2222-2222-222222222222}", sanitized);
        Assert.Contains("App.csproj", sanitized);
        Assert.Contains("{11111111-1111-1111-1111-111111111111}", sanitized);
    }

    [Fact]
    public void SanitizeSlnText_WithoutShproj_ReturnsOriginalText()
    {
        var originalSln = "Project(\"{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}\") = \"App\", \"App.csproj\", \"{11111111-1111-1111-1111-111111111111}\"\r\nEndProject";
        var sanitized = SolutionSanitizer.SanitizeSlnText(originalSln);
        Assert.Equal(originalSln, sanitized);
    }

    [Fact]
    public void Create_WithShproj_CreatesTemporarySln_AndDeletesOnDispose()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "SlnSanitizerTest_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        try
        {
            var slnPath = Path.Combine(tempDir, "Test.sln");
            var slnContent = "Project(\"{D954291E-2A0B-460D-934E-DC6B0785DB48}\") = \"WebApi\", \"WebApi.shproj\", \"{22222222-2222-2222-2222-222222222222}\"\r\nEndProject";
            File.WriteAllText(slnPath, slnContent);

            string effectivePath;
            using (var sanitizer = SolutionSanitizer.Create(slnPath))
            {
                Assert.True(sanitizer.IsSanitized);
                effectivePath = sanitizer.EffectiveSlnPath;
                Assert.NotEqual(slnPath, effectivePath);
                Assert.True(File.Exists(effectivePath));
                var content = File.ReadAllText(effectivePath);
                Assert.DoesNotContain("WebApi.shproj", content);
            }

            Assert.False(File.Exists(effectivePath));
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }
}
