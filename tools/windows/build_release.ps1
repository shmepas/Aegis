$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$cmakeCandidates = @(
    (Get-Command cmake.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -First 1),
    'C:\Program Files\Microsoft Visual Studio\2022\Community\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe'
)
$cmake = $cmakeCandidates | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
$qtRoot = if ($env:AEGIS_QT_ROOT) { $env:AEGIS_QT_ROOT } else { 'C:\Qt\6.12.1\mingw_64' }
$mingwRoot = if ($env:AEGIS_MINGW_ROOT) { $env:AEGIS_MINGW_ROOT } else { 'C:\Qt\Tools\mingw1510_64' }
$ninja = if ($env:AEGIS_NINJA) { $env:AEGIS_NINJA } else { 'C:\Qt\Tools\Ninja\ninja.exe' }
$objdump = Join-Path $mingwRoot 'bin\objdump.exe'
$nm = Join-Path $mingwRoot 'bin\nm.exe'
$buildDir = Join-Path $repoRoot 'out\build\qt-mingw-release-native'
$releaseDir = Join-Path $repoRoot 'release'
$stageDir = Join-Path $releaseDir 'Aegis-Windows-0.2.2-preview'
$windeployqt = Join-Path $qtRoot 'bin\windeployqt.exe'

if (-not $cmake) { throw 'CMake не найден. Установи CMake или Visual Studio CMake tools.' }
foreach ($required in @((Join-Path $mingwRoot 'bin\gcc.exe'), (Join-Path $mingwRoot 'bin\g++.exe'), $ninja, $windeployqt, $objdump, $nm)) {
    if (-not (Test-Path $required)) { throw "Не найден инструмент сборки: $required" }
}
$env:PATH = (Join-Path $qtRoot 'bin') + ';' + (Join-Path $mingwRoot 'bin') + ';' + (Split-Path $ninja) + ';' + $env:PATH

& $cmake -S $repoRoot -B $buildDir -G Ninja -DCMAKE_BUILD_TYPE=Release `
    "-DCMAKE_C_COMPILER=$(Join-Path $mingwRoot 'bin\gcc.exe')" `
    "-DCMAKE_CXX_COMPILER=$(Join-Path $mingwRoot 'bin\g++.exe')" `
    "-DCMAKE_MAKE_PROGRAM=$ninja" "-DCMAKE_PREFIX_PATH=$qtRoot"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& $cmake --build $buildDir --target aegis aegis_cli
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& (Join-Path $buildDir 'aegis_cli.exe') scan (Join-Path $repoRoot 'README.md')
if ($LASTEXITCODE -ne 0) { throw 'Проверочный запуск aegis_cli завершился ошибкой.' }

$resolvedReleaseDir = [System.IO.Path]::GetFullPath($releaseDir).TrimEnd('\') + '\'
$resolvedStageDir = [System.IO.Path]::GetFullPath($stageDir)
if (-not $resolvedStageDir.StartsWith($resolvedReleaseDir, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "Каталог сборки оказался за пределами release/: $resolvedStageDir"
}
if (Test-Path -LiteralPath $stageDir) {
    $stageItem = Get-Item -LiteralPath $stageDir -Force
    if ($stageItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        throw "Каталог сборки не должен быть ссылкой: $resolvedStageDir"
    }
    Remove-Item -LiteralPath $stageDir -Recurse -Force
}
New-Item -ItemType Directory -Force -Path $stageDir | Out-Null
& $windeployqt --release --no-translations --compiler-runtime --dir $stageDir (Join-Path $buildDir 'aegis.exe')
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Copy-Item (Join-Path $buildDir 'aegis.exe') (Join-Path $stageDir 'Aegis.exe') -Force
$peInformation = & $objdump -p (Join-Path $stageDir 'Aegis.exe')
$peText = $peInformation -join [System.Environment]::NewLine
if ($LASTEXITCODE -ne 0 -or $peText -notmatch 'DYNAMIC_BASE' -or $peText -notmatch 'NX_COMPAT') {
    throw 'PE-файл не содержит ожидаемые флаги ASLR и NX.'
}
$symbolTable = & $nm (Join-Path $stageDir 'Aegis.exe') 2>$null
if ($symbolTable) { throw 'В Release EXE остались таблицы символов.' }
foreach ($directory in @('engine', 'signatures', 'icons')) {
    $sourceDirectory = Join-Path $buildDir $directory
    $destinationDirectory = Join-Path $stageDir $directory
    New-Item -ItemType Directory -Force -Path $destinationDirectory | Out-Null
    Get-ChildItem -LiteralPath $sourceDirectory -Force | ForEach-Object {
        Copy-Item -LiteralPath $_.FullName -Destination $destinationDirectory -Recurse -Force
    }
}
$requiredSignatureFile = Join-Path $stageDir 'signatures\sha256.txt'
$requiredRulesFile = Join-Path $stageDir 'engine\rules.yarc'
if (-not (Test-Path -LiteralPath $requiredSignatureFile -PathType Leaf)) {
    throw "В пакет не попала база сигнатур: $requiredSignatureFile"
}
if (-not (Test-Path -LiteralPath $requiredRulesFile -PathType Leaf)) {
    throw "В пакет не попали правила YARA: $requiredRulesFile"
}
Copy-Item (Join-Path $repoRoot 'README.md'), (Join-Path $repoRoot 'LICENSE') $stageDir -Force
New-Item -ItemType Directory -Force -Path (Join-Path $stageDir 'docs') | Out-Null
Copy-Item (Join-Path $repoRoot 'docs\architecture\ЛИЦЕНЗИЯ.md') (Join-Path $stageDir 'docs\ЛИЦЕНЗИЯ.md') -Force

& (Join-Path $repoRoot 'tools\windows\build_installer.ps1')
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$portableArchive = Join-Path $releaseDir 'Aegis-Windows-amd64-0.2.2-preview.zip'
Compress-Archive -Path (Join-Path $stageDir '*') -DestinationPath $portableArchive -CompressionLevel Optimal -Force
$artifacts = @(
    'Aegis-Setup-0.2.2-preview.exe',
    'Aegis-Windows-amd64-0.2.2-preview.zip',
    'aegis-fanotify-guard_0.2.0~preview1_amd64.deb',
    'Aegis-Linux-amd64-0.2.0-preview.tar.gz'
)
$hashLines = foreach ($artifact in $artifacts) {
    $artifactPath = Join-Path $releaseDir $artifact
    if (Test-Path -LiteralPath $artifactPath) {
        $hash = Get-FileHash -LiteralPath $artifactPath -Algorithm SHA256
        '{0}  {1}' -f $hash.Hash, $artifact
    }
}
Set-Content -LiteralPath (Join-Path $releaseDir 'SHA256SUMS.txt') -Value $hashLines -Encoding ascii
