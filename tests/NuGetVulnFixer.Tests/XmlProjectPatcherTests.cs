using System.Text;
using Xunit;

namespace NuGetVulnFixer.Tests;

public class XmlProjectPatcherTests
{
    [Fact]
    public void UpdateExistingPackageVersion_PreservesFormattingAndComments()
    {
        var tempFile = Path.GetTempFileName();
        try
        {
            var initialXml = string.Join("\r\n", new[]
            {
                "<Project>",
                "  <!-- CPM settings -->",
                "  <PropertyGroup>",
                "    <ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally>",
                "  </PropertyGroup>",
                "  <ItemGroup>",
                "    <!-- Crucial dependency -->",
                "    <PackageVersion Include=\"Newtonsoft.Json\" Version=\"12.0.1\" />",
                "  </ItemGroup>",
                "</Project>"
            });

            File.WriteAllText(tempFile, initialXml);

            var patcher = new XmlProjectPatcher();
            patcher.UpdateOrAddPackageVersion(tempFile, "Newtonsoft.Json", "13.0.3");

            var updatedXml = File.ReadAllText(tempFile);
            Assert.Contains("Version=\"13.0.3\"", updatedXml);
            Assert.Contains("<!-- CPM settings -->", updatedXml);
            Assert.Contains("<!-- Crucial dependency -->", updatedXml);
            Assert.Contains("\r\n", updatedXml);
            Assert.Contains("    <PackageVersion Include=\"Newtonsoft.Json\" Version=\"13.0.3\" />", updatedXml);
        }
        finally
        {
            if (File.Exists(tempFile)) File.Delete(tempFile);
        }
    }

    [Fact]
    public void AddNewPackageVersion_AndEnablePinning_PreservesStructure()
    {
        var tempFile = Path.GetTempFileName();
        try
        {
            var initialXml = string.Join("\n", new[]
            {
                "<Project>",
                "  <PropertyGroup>",
                "    <ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally>",
                "  </PropertyGroup>",
                "  <ItemGroup>",
                "    <PackageVersion Include=\"ExistingPkg\" Version=\"1.0.0\" />",
                "  </ItemGroup>",
                "</Project>"
            });

            File.WriteAllText(tempFile, initialXml);

            var patcher = new XmlProjectPatcher();
            patcher.EnsureCentralTransitivePinning(tempFile);
            patcher.UpdateOrAddPackageVersion(tempFile, "PinnedPkg", "2.1.0");

            var updatedXml = File.ReadAllText(tempFile);
            Assert.Contains("<CentralPackageTransitivePinningEnabled>true</CentralPackageTransitivePinningEnabled>", updatedXml);
            Assert.Contains("<PackageVersion Include=\"PinnedPkg\" Version=\"2.1.0\" />", updatedXml);
            Assert.DoesNotContain("\r\n", updatedXml); // Preserved Unix LF line endings
        }
        finally
        {
            if (File.Exists(tempFile)) File.Delete(tempFile);
        }
    }

    [Fact]
    public void UpdateAndAddPackageReference_InCsproj_PreservesCommentsAndIndents()
    {
        var tempFile = Path.GetTempFileName();
        try
        {
            var initialXml = string.Join("\r\n", new[]
            {
                "<Project Sdk=\"Microsoft.NET.Sdk\">",
                "  <PropertyGroup>",
                "    <TargetFramework>net8.0</TargetFramework>",
                "  </PropertyGroup>",
                "  <!-- External packages -->",
                "  <ItemGroup>",
                "    <PackageReference Include=\"PackageA\" Version=\"1.0.0\" />",
                "  </ItemGroup>",
                "</Project>"
            });

            File.WriteAllText(tempFile, initialXml);

            var patcher = new XmlProjectPatcher();
            patcher.UpdateOrAddPackageReference(tempFile, "PackageA", "1.0.5");
            patcher.UpdateOrAddPackageReference(tempFile, "PackageB", "2.0.0");

            var updatedXml = File.ReadAllText(tempFile);
            Assert.Contains("<PackageReference Include=\"PackageA\" Version=\"1.0.5\" />", updatedXml);
            Assert.Contains("<PackageReference Include=\"PackageB\" Version=\"2.0.0\" />", updatedXml);
            Assert.Contains("<!-- External packages -->", updatedXml);
            Assert.Contains("    <PackageReference Include=\"PackageB\" Version=\"2.0.0\" />", updatedXml);
        }
        finally
        {
            if (File.Exists(tempFile)) File.Delete(tempFile);
        }
    }

    [Fact]
    public void FileSnapshotManager_CapturesAndRollsBackFiles()
    {
        var tempFile = Path.GetTempFileName();
        try
        {
            File.WriteAllText(tempFile, "OriginalContent");
            var manager = new FileSnapshotManager();
            manager.Capture(new[] { tempFile });

            File.WriteAllText(tempFile, "ModifiedContent");
            var modified = manager.GetModifiedFiles(new[] { tempFile });
            Assert.Single(modified);

            manager.Rollback(new[] { tempFile });
            Assert.Equal("OriginalContent", File.ReadAllText(tempFile));
            Assert.Empty(manager.GetModifiedFiles(new[] { tempFile }));
        }
        finally
        {
            if (File.Exists(tempFile)) File.Delete(tempFile);
        }
    }

    [Fact]
    public void FileSnapshotManager_PreservesBomOnRollback()
    {
        var tempFile = Path.GetTempFileName();
        try
        {
            var utf8Bom = new UTF8Encoding(true);
            File.WriteAllText(tempFile, "ContentWithBom", utf8Bom);
            var initialBytes = File.ReadAllBytes(tempFile);
            Assert.Equal(0xEF, initialBytes[0]);
            Assert.Equal(0xBB, initialBytes[1]);
            Assert.Equal(0xBF, initialBytes[2]);

            var manager = new FileSnapshotManager();
            manager.Capture(new[] { tempFile });

            File.WriteAllText(tempFile, "ModifiedText", new UTF8Encoding(false));
            manager.Rollback(new[] { tempFile });

            var rolledBackBytes = File.ReadAllBytes(tempFile);
            Assert.Equal(initialBytes, rolledBackBytes);
        }
        finally
        {
            if (File.Exists(tempFile)) File.Delete(tempFile);
        }
    }

    [Fact]
    public void UpdateOrAddPackageReference_WithLowercaseAttributes_UpdatesCorrectly()
    {
        var tempFile = Path.GetTempFileName();
        try
        {
            var initialXml = "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><PackageReference include=\"MyPackage\" version=\"1.0.0\" /></ItemGroup></Project>";
            File.WriteAllText(tempFile, initialXml);

            var patcher = new XmlProjectPatcher();
            patcher.UpdateOrAddPackageReference(tempFile, "MyPackage", "2.0.0");

            var updatedXml = File.ReadAllText(tempFile);
            Assert.Contains("version=\"2.0.0\"", updatedXml);
            Assert.DoesNotContain("Version=", updatedXml); // didn't add duplicate attribute
        }
        finally
        {
            if (File.Exists(tempFile)) File.Delete(tempFile);
        }
    }
}
