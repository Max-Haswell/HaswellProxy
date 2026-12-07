# build_msi.ps1 — собирает установщик HaswellProxy.msi (WiX v3: candle + light).
#
# Пример:
#   powershell -ExecutionPolicy Bypass -File installer\build_msi.ps1 -Version 4.0.0
#
# Требования: установленный WiX Toolset 3.x (на GitHub-раннерах есть;
# если нет — скрипт поставит его через chocolatey).

param(
    [string]$Version = "1.0.0",
    [string]$SourceDir = "",
    [string]$OutFile = "HaswellProxy-Setup.msi"
)

$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
if (-not $SourceDir) { $SourceDir = $root }
$SourceDir = (Resolve-Path $SourceDir).Path

Write-Host "HaswellProxy MSI: версия $Version, исходники $SourceDir"

# --------------------------------------------------------------- WiX v3
function Find-WixBin {
    $known = @(
        "C:\Program Files (x86)\WiX Toolset v3.14\bin",
        "C:\Program Files (x86)\WiX Toolset v3.11\bin",
        "C:\Program Files\WiX Toolset v3.14\bin"
    )
    foreach ($path in $known) {
        if (Test-Path (Join-Path $path "candle.exe")) { return $path }
    }
    $cmd = Get-Command candle.exe -ErrorAction SilentlyContinue
    if ($cmd) { return (Split-Path $cmd.Source) }
    $found = Get-ChildItem "C:\Program Files (x86)\WiX Toolset*" -Directory -ErrorAction SilentlyContinue |
             Sort-Object Name -Descending | Select-Object -First 1
    if ($found -and (Test-Path (Join-Path $found.FullName "bin\candle.exe"))) {
        return (Join-Path $found.FullName "bin")
    }
    return $null
}

$wixBin = Find-WixBin
if (-not $wixBin) {
    Write-Host "WiX Toolset не найден — ставлю через chocolatey…"
    choco install wixtoolset --no-progress -y | Out-Host
    $wixBin = Find-WixBin
}
if (-not $wixBin) { throw "Не удалось найти WiX Toolset (candle.exe)" }
Write-Host "WiX: $wixBin"

# ------------------------------------------------------------ подготовка
$stage = Join-Path $root "build\msi"
if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
New-Item -ItemType Directory -Force -Path $stage | Out-Null

Copy-Item (Join-Path $SourceDir "HaswellProxy.exe") $stage
Copy-Item (Join-Path $SourceDir "README.md") $stage
Copy-Item (Join-Path $root "src\icon.ico") $stage
Copy-Item (Join-Path $PSScriptRoot "HaswellProxy.wxs") $stage

# --------------------------------------------------------------- сборка
Push-Location $stage
try {
    & (Join-Path $wixBin "candle.exe") -nologo -arch x64 -ext WixUIExtension `
        "-dVersion=$Version" -out "product.wixobj" "HaswellProxy.wxs"
    if ($LASTEXITCODE -ne 0) { throw "candle завершился с кодом $LASTEXITCODE" }

    & (Join-Path $wixBin "light.exe") -nologo -ext WixUIExtension -cultures:ru-ru -sval `
        -out (Join-Path $root $OutFile) "product.wixobj"
    if ($LASTEXITCODE -ne 0) { throw "light завершился с кодом $LASTEXITCODE" }
}
finally {
    Pop-Location
}

$msi = Join-Path $root $OutFile
if (-not (Test-Path $msi)) { throw "MSI не собрался: $msi" }
$size = [math]::Round((Get-Item $msi).Length / 1MB, 2)
Write-Host "Готово: $OutFile ($size МБ)"
