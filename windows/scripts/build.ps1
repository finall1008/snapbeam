param(
    [ValidateSet("Debug", "Release")]
    [string]$Configuration = "Release",

    [ValidateSet("x64", "ARM64")]
    [string]$Platform = "x64",

    [switch]$SkipTests,
    [switch]$PublishPortable
)

$ErrorActionPreference = "Stop"

$windowsRoot = Split-Path -Parent $PSScriptRoot
Push-Location $windowsRoot
try {
    if (-not $SkipTests) {
        Write-Host "==> Running SnapBeam.Core.Tests..." -ForegroundColor Cyan
        dotnet test tests\SnapBeam.Core.Tests\SnapBeam.Core.Tests.csproj -c $Configuration
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }

    if ($PublishPortable) {
        $rid = if ($Platform -eq "ARM64") { "win-arm64" } else { "win-x64" }
        $outDir = Join-Path $windowsRoot "artifacts\SnapBeam-$Configuration-$rid"
        Write-Host "==> Publishing unpackaged WinUI 3 app to $outDir..." -ForegroundColor Cyan
        dotnet publish src\SnapBeam.App\SnapBeam.App.csproj `
            -c $Configuration `
            -p:Platform=$Platform `
            -r $rid `
            --self-contained true `
            -p:WindowsAppSDKSelfContained=true `
            -o $outDir
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        Write-Host "==> Published: $(Join-Path $outDir 'SnapBeam.exe')" -ForegroundColor Green
    }
    else {
        Write-Host "==> Building SnapBeam WinUI 3 ($Configuration | $Platform)..." -ForegroundColor Cyan
        dotnet build SnapBeam.sln -c $Configuration -p:Platform=$Platform
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        $exePath = Join-Path $windowsRoot "src\SnapBeam.App\bin\$Platform\$Configuration\net10.0-windows10.0.26100.0\win-$($Platform.ToLower())\SnapBeam.exe"
        if (-not (Test-Path $exePath)) {
            $exePath = Join-Path $windowsRoot "src\SnapBeam.App\bin\$Platform\$Configuration\net10.0-windows10.0.26100.0\SnapBeam.exe"
        }
        Write-Host "==> Built: $exePath" -ForegroundColor Green
    }
}
finally {
    Pop-Location
}
