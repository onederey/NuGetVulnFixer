<#
.SYNOPSIS
    Builds NuGetVulnFixer as a single-file executable.

.DESCRIPTION
    Publishes src/NuGetVulnFixer/NuGetVulnFixer.csproj using dotnet publish
    with PublishSingleFile enabled and native runtime libraries bundled into
    the resulting executable.

.PARAMETER Configuration
    Build configuration (default: Release).

.PARAMETER Runtime
    Target Runtime Identifier (default: win-x64).

.PARAMETER OutputDir
    Output directory for the published executable (default: ./publish).

.PARAMETER FrameworkDependent
    Produce a framework-dependent single-file executable instead of a self-contained one.

.PARAMETER Clean
    Remove OutputDir before publishing.

.EXAMPLE
    .\build.ps1

.EXAMPLE
    .\build.ps1 -Runtime win-arm64 -OutputDir .\dist -Clean
#>

[CmdletBinding()]
param(
    [string]$Configuration = "Release",
    [string]$Runtime = "win-x64",
    [string]$OutputDir = "",
    [switch]$FrameworkDependent,
    [switch]$Clean
)

$ErrorActionPreference = "Stop"

$repoRoot = $PSScriptRoot
$projectPath = Join-Path (Join-Path (Join-Path $repoRoot "src") "NuGetVulnFixer") "NuGetVulnFixer.csproj"

if (-not (Test-Path -LiteralPath $projectPath)) {
    throw "Project file not found: $projectPath"
}

if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = Join-Path $repoRoot "publish"
}
elseif (-not [System.IO.Path]::IsPathRooted($OutputDir)) {
    $OutputDir = [System.IO.Path]::GetFullPath((Join-Path (Get-Location).Path $OutputDir))
}

$dotnetCmd = Get-Command dotnet -ErrorAction SilentlyContinue
if (-not $dotnetCmd) {
    throw "dotnet CLI not found in PATH. Please install the .NET SDK."
}

if ($Clean -and (Test-Path -LiteralPath $OutputDir)) {
    Write-Host "Cleaning output directory: $OutputDir"
    Remove-Item -LiteralPath $OutputDir -Recurse -Force
}

$selfContainedValue = if ($FrameworkDependent) { "false" } else { "true" }

$publishArgs = @(
    "publish"
    $projectPath
    "-c", $Configuration
    "-r", $Runtime
    "-o", $OutputDir
    "--self-contained", $selfContainedValue
    "-p:PublishSingleFile=true"
    "-p:IncludeNativeLibrariesForSelfExtract=true"
    "-p:EnableCompressionInSingleFile=true"
    "-p:DebugType=embedded"
)

Write-Host "Publishing single-file executable..."
Write-Host "  Project:        $projectPath"
Write-Host "  Configuration:  $Configuration"
Write-Host "  Runtime:        $Runtime"
Write-Host "  Self-contained: $selfContainedValue"
Write-Host "  Output:         $OutputDir"

& dotnet @publishArgs
if ($LASTEXITCODE -ne 0) {
    throw "dotnet publish failed with exit code $LASTEXITCODE."
}

$exeName = if ($Runtime -like "win-*") { "NuGetVulnFixer.exe" } else { "NuGetVulnFixer" }
$exePath = Join-Path $OutputDir $exeName

if (Test-Path -LiteralPath $exePath) {
    $sizeMb = [Math]::Round((Get-Item -LiteralPath $exePath).Length / 1MB, 2)
    Write-Host ""
    Write-Host "Build succeeded: $exePath ($sizeMb MB)" -ForegroundColor Green
}
else {
    Write-Host ""
    Write-Host "Publish succeeded. Output directory: $OutputDir" -ForegroundColor Green
}
