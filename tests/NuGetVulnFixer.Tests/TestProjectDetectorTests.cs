using Xunit;

namespace NuGetVulnFixer.Tests;

public class TestProjectDetectorTests
{
    [Fact]
    public void IsTestProject_ByFileName_ReturnsTrue()
    {
        Assert.True(TestProjectDetector.IsTestProject(@"C:\repos\App\App.Tests.csproj"));
        Assert.True(TestProjectDetector.IsTestProject(@"C:\repos\App\App.Test.csproj"));
        Assert.True(TestProjectDetector.IsTestProject(@"C:\repos\App\App.UnitTests.csproj"));
        Assert.True(TestProjectDetector.IsTestProject(@"C:\repos\App\App.IntegrationTests.csproj"));
        Assert.True(TestProjectDetector.IsTestProject(@"C:\repos\App\MyService.Specs.csproj"));
    }

    [Fact]
    public void IsTestProject_ByDirectory_ReturnsTrue()
    {
        Assert.True(TestProjectDetector.IsTestProject(@"C:\repos\App\tests\MyService\Service.csproj"));
        Assert.True(TestProjectDetector.IsTestProject(@"C:\repos\App\test\MyService\Service.csproj"));
    }

    [Fact]
    public void IsTestProject_NonTestProject_ReturnsFalse()
    {
        Assert.False(TestProjectDetector.IsTestProject(@"C:\repos\App\src\MyService\Service.csproj"));
        Assert.False(TestProjectDetector.IsTestProject(@"C:\repos\App\src\Web\Web.csproj"));
    }

    [Fact]
    public void IsTestProject_ByCsprojContent_IsTestProjectTrue_ReturnsTrue()
    {
        var tempFile = Path.GetTempFileName() + ".csproj";
        try
        {
            File.WriteAllText(tempFile, "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><IsTestProject>true</IsTestProject></PropertyGroup></Project>");
            Assert.True(TestProjectDetector.IsTestProject(tempFile));
        }
        finally
        {
            if (File.Exists(tempFile)) File.Delete(tempFile);
        }
    }

    [Fact]
    public void IsTestProject_ByCsprojContent_IsTestProjectFalse_OverridesNameHeuristics()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "TestDet_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        var tempFile = Path.Combine(tempDir, "Helper.Tests.csproj");
        try
        {
            File.WriteAllText(tempFile, "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><IsTestProject>false</IsTestProject></PropertyGroup></Project>");
            Assert.False(TestProjectDetector.IsTestProject(tempFile));
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public void IsTestProject_ByCsprojContent_TestPackageReferences_ReturnsTrue()
    {
        var tempFile = Path.GetTempFileName() + ".csproj";
        try
        {
            File.WriteAllText(tempFile, "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><PackageReference Include=\"xunit\" Version=\"2.4.2\" /></ItemGroup></Project>");
            Assert.True(TestProjectDetector.IsTestProject(tempFile));
        }
        finally
        {
            if (File.Exists(tempFile)) File.Delete(tempFile);
        }
    }

    [Fact]
    public void SolutionProjectExtractor_ExtractsAllProjects()
    {
        var slnText = @"
Microsoft Visual Studio Solution File, Format Version 12.00
Project(""{9A19103F-16F7-4668-BE54-9A1E7A4F7556}"") = ""App"", ""src\App\App.csproj"", ""{AAA}""
EndProject
Project(""{9A19103F-16F7-4668-BE54-9A1E7A4F7556}"") = ""App.Tests"", ""tests\App.Tests\App.Tests.csproj"", ""{BBB}""
EndProject
";
        var paths = SolutionProjectExtractor.GetProjectPaths(slnText, @"C:\repos\App");
        Assert.Equal(2, paths.Count);
        Assert.EndsWith(@"src\App\App.csproj", paths[0]);
        Assert.EndsWith(@"tests\App.Tests\App.Tests.csproj", paths[1]);
    }
}
