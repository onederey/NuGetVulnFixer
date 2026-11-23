using NuGet.Packaging;
using NuGet.ProjectModel;
using NuGet.Versioning;
using Xunit;
using Xunit.Abstractions;

namespace NuGetVulnFixer.Tests;

public class ProjectReferenceAssetTest
{
    private readonly ITestOutputHelper _output;

    public ProjectReferenceAssetTest(ITestOutputHelper output)
    {
        _output = output;
    }

    [Fact]
    public void FindDirectParents_WhenParentBroughtViaProjectReference_FindsRootPackage()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "ProjRefTest_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        var objDir = Path.Combine(tempDir, "obj");
        Directory.CreateDirectory(objDir);
        var projPath = Path.Combine(tempDir, "PushNotificationProxy.App.csproj");
        File.WriteAllText(projPath, "");

        // App has a ProjectReference to PushNotificationProxy.Core
        // Core has PackageReference to MyCompany.BigUtilities
        // MyCompany.BigUtilities has dependency TransitiveVuln
        var assetsJson = @"{
  ""version"": 3,
  ""targets"": {
    ""net8.0"": {
      ""PushNotificationProxy.Core/1.0.0"": {
        ""type"": ""project"",
        ""framework"": ""net8.0"",
        ""dependencies"": {
          ""MyCompany.BigUtilities"": ""1.0.0""
        }
      },
      ""Serilog/3.1.1"": {
        ""type"": ""package""
      },
      ""MyCompany.BigUtilities/1.0.0"": {
        ""type"": ""package"",
        ""dependencies"": {
          ""TransitiveVuln"": ""1.0.0""
        }
      },
      ""TransitiveVuln/1.0.0"": {
        ""type"": ""package""
      }
    }
  },
  ""libraries"": {
    ""PushNotificationProxy.Core/1.0.0"": { ""type"": ""project"" },
    ""Serilog/3.1.1"": { ""type"": ""package"" },
    ""MyCompany.BigUtilities/1.0.0"": { ""type"": ""package"" },
    ""TransitiveVuln/1.0.0"": { ""type"": ""package"" }
  },
  ""project"": {
    ""version"": ""1.0.0"",
    ""restore"": {
      ""projectUniqueName"": """ + projPath.Replace('\\', '/') + @""",
      ""projectName"": ""PushNotificationProxy.App"",
      ""projectPath"": """ + projPath.Replace('\\', '/') + @"""
    },
    ""frameworks"": {
      ""net8.0"": {
        ""dependencies"": {
          ""Serilog"": {
            ""target"": ""Package"",
            ""version"": ""[3.1.1, )""
          }
        },
        ""projectReferences"": {
          ""../PushNotificationProxy.Core/PushNotificationProxy.Core.csproj"": {
            ""projectPath"": ""../PushNotificationProxy.Core/PushNotificationProxy.Core.csproj""
          }
        }
      }
    }
  }
}";
        File.WriteAllText(Path.Combine(objDir, "project.assets.json"), assetsJson);

        var depGraph = new DependencyGraph(new TestNuGetPackageClient());
        var parents = depGraph.FindDirectParents(projPath, "net8.0", "TransitiveVuln");

        _output.WriteLine($"Parents count: {parents.Count}");
        foreach (var p in parents)
        {
            _output.WriteLine($"Parent: {p.ParentPackageId} {p.CurrentVersion}");
        }

        Assert.NotEmpty(parents);
        Assert.Single(parents);
        Assert.Equal("MyCompany.BigUtilities", parents[0].ParentPackageId);
        Assert.Equal(NuGetVersion.Parse("1.0.0"), parents[0].CurrentVersion);
    }

    [Fact]
    public void FindDirectParents_WhenCpmUsedAndTransitiveNotDeclared_FindsDeclaredCpmParent()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "CpmParentTest_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        var projDir = Path.Combine(tempDir, "src", "PushNotificationProxy.App");
        Directory.CreateDirectory(projDir);
        var objDir = Path.Combine(projDir, "obj");
        Directory.CreateDirectory(objDir);
        var projPath = Path.Combine(projDir, "PushNotificationProxy.App.csproj");
        File.WriteAllText(projPath, "");

        // Directory.Packages.props at solution root defines MyCompany.BigUtilities
        var propsContent = @"<Project>
  <PropertyGroup>
    <ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally>
  </PropertyGroup>
  <ItemGroup>
    <PackageVersion Include=""MyCompany.BigUtilities"" Version=""1.0.0"" />
    <PackageVersion Include=""Serilog"" Version=""3.1.1"" />
  </ItemGroup>
</Project>";
        File.WriteAllText(Path.Combine(tempDir, "Directory.Packages.props"), propsContent);

        var assetsJson = @"{
  ""version"": 3,
  ""targets"": {
    ""net8.0"": {
      ""Serilog/3.1.1"": {
        ""type"": ""package""
      },
      ""MyCompany.BigUtilities/1.0.0"": {
        ""type"": ""package"",
        ""dependencies"": {
          ""TransitiveVuln"": ""1.0.0""
        }
      },
      ""TransitiveVuln/1.0.0"": {
        ""type"": ""package""
      }
    }
  },
  ""libraries"": {
    ""Serilog/3.1.1"": { ""type"": ""package"" },
    ""MyCompany.BigUtilities/1.0.0"": { ""type"": ""package"" },
    ""TransitiveVuln/1.0.0"": { ""type"": ""package"" }
  },
  ""project"": {
    ""version"": ""1.0.0"",
    ""restore"": {
      ""projectUniqueName"": """ + projPath.Replace('\\', '/') + @""",
      ""projectName"": ""PushNotificationProxy.App"",
      ""projectPath"": """ + projPath.Replace('\\', '/') + @"""
    },
    ""frameworks"": {
      ""net8.0"": {
        ""dependencies"": {
          ""Serilog"": {
            ""target"": ""Package"",
            ""version"": ""[3.1.1, )""
          }
        }
      }
    }
  }
}";
        File.WriteAllText(Path.Combine(objDir, "project.assets.json"), assetsJson);

        var depGraph = new DependencyGraph(new TestNuGetPackageClient());
        var parents = depGraph.FindDirectParents(projPath, "net8.0", "TransitiveVuln");

        Assert.Single(parents);
        Assert.Equal("MyCompany.BigUtilities", parents[0].ParentPackageId);
    }
}
