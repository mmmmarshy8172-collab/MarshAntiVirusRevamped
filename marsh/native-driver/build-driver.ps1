param(
    [ValidateSet("Debug", "Release")]
    [string]$Configuration = "Debug"
)

$ErrorActionPreference = "Stop"

$project = Join-Path $PSScriptRoot "MarshFsObserver.vcxproj"
$version = "10.0.28000.0"
$kits = Join-Path "${env:ProgramFiles(x86)}" "Windows Kits\10"
$vswhere = Join-Path "${env:ProgramFiles(x86)}" "Microsoft Visual Studio\Installer\vswhere.exe"

if (-not (Test-Path $project -PathType Leaf)) {
    throw "Driver project not found: $project"
}
if (-not (Test-Path $vswhere -PathType Leaf)) {
    throw "vswhere.exe not found. Install Visual Studio Installer."
}

$vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $vs) {
    throw "The Visual Studio MSVC x64/x86 build tools component is missing."
}

$msbuild = Join-Path $vs "MSBuild\Current\Bin\MSBuild.exe"
$compiler = Get-ChildItem (Join-Path $vs "VC\Tools\MSVC") -Filter "cl.exe" -Recurse -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -match "\\Hostx64\\x64\\cl\.exe$" } |
    Select-Object -First 1

if (-not (Test-Path $msbuild -PathType Leaf)) {
    throw "MSBuild.exe not found: $msbuild"
}
if (-not $compiler) {
    throw "MSVC x64 compiler cl.exe not found."
}
foreach ($relative in @(
    "Include\$version\km\fltKernel.h",
    "Lib\$version\km\x64\ntoskrnl.lib",
    "Lib\$version\km\x64\fltmgr.lib",
    "build\$version\WindowsDriver.Common.targets"
)) {
    $required = Join-Path $kits $relative
    if (-not (Test-Path $required -PathType Leaf)) {
        throw "Required WDK component not found: $required"
    }
}

Write-Host "Building source-only Marsh file-system observer ($Configuration|x64)..."
& $msbuild $project /m /t:Rebuild "/p:Configuration=$Configuration" /p:Platform=x64 "/p:WindowsTargetPlatformVersion=$version" /v:minimal
if ($LASTEXITCODE -ne 0) {
    throw "MSBuild failed with exit code $LASTEXITCODE."
}

$binary = Join-Path $PSScriptRoot "bin\$Configuration\MarshFsObserver.sys"
if (-not (Test-Path $binary -PathType Leaf)) {
    throw "MSBuild completed but the expected driver binary is missing: $binary"
}

$hash = (Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash
Write-Host "Build output: $binary"
Write-Host "SHA-256: $hash"
Write-Host "Build only. This script does not install, register, sign, or load the driver."
