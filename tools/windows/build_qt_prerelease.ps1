param(
    [string]$QtRoot = 'C:\Qt\6.12.1\mingw_64',
    [string]$Version = '0.3.4-preview'
)

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$cmake = 'C:\Program Files\Microsoft Visual Studio\2022\Community\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe'
$qtBase = Split-Path (Split-Path $QtRoot -Parent) -Parent
$ninja = Join-Path $qtBase 'Tools\Ninja\ninja.exe'
$mingw = Join-Path $qtBase 'Tools\mingw1510_64\bin'
$build = Join-Path $repo 'out\build\qt-mingw-release'
$release = Join-Path $repo 'release'
$setupName = "Aegis-Setup-$Version-Qt-TEST-VM.exe"
$setupPath = Join-Path $release $setupName
$innoName = "Aegis-Setup-$Version-Inno-TEST-VM.exe"
$innoPath = Join-Path $release $innoName

if (-not (Test-Path -LiteralPath $cmake -PathType Leaf)) { throw "Не найден CMake: $cmake" }
if (-not (Test-Path -LiteralPath $ninja -PathType Leaf)) { throw "Не найден Ninja: $ninja" }
if (-not (Test-Path -LiteralPath (Join-Path $QtRoot 'bin\windeployqt.exe') -PathType Leaf)) { throw "Не найден Qt в $QtRoot" }
if (Test-Path -LiteralPath $setupPath) { throw "Файл уже существует; во избежание перезаписи сборка остановлена: $setupPath" }
if (Test-Path -LiteralPath $innoPath) { throw "Файл уже существует; во избежание перезаписи сборка остановлена: $innoPath" }

$env:PATH = (Join-Path $QtRoot 'bin') + ';' + $mingw + ';' + (Split-Path $ninja -Parent) + ';' + $env:PATH
$prefix = $QtRoot.Replace('\', '/')
& $cmake -S $repo -B $build -G Ninja -DCMAKE_BUILD_TYPE=Release "-DCMAKE_PREFIX_PATH=$prefix"
if ($LASTEXITCODE -ne 0) { throw 'Конфигурация Release завершилась ошибкой.' }
& $cmake --build $build --target aegis aegis_uninstall aegis_setup_ui aegis_setup_bootstrap aegis_file_scanner_test aegis_quarantine_store_test aegis_graph_physics_test aegis_install_transaction_test aegis_process_termination_test
if ($LASTEXITCODE -ne 0) { throw 'Сборка Release завершилась ошибкой.' }
$ctest = Join-Path (Split-Path $cmake -Parent) 'ctest.exe'
& $ctest --test-dir $build --output-on-failure
if ($LASTEXITCODE -ne 0) { throw 'Тесты Release завершились ошибкой.' }

$stamp = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')
$stage = Join-Path $repo "out\qt-installer-stage-$stamp"
New-Item -ItemType Directory -Path $stage | Out-Null
$required = @('aegis.exe', 'AegisSetupUi.exe', 'AegisUninstall.exe', 'signatures', 'engine', 'icons', 'assets\installer')
foreach ($item in $required) {
    $source = Join-Path $build $item
    if (-not (Test-Path -LiteralPath $source)) { throw "В Release-сборке отсутствует обязательный компонент: $item" }
    Copy-Item -LiteralPath $source -Destination (Join-Path $stage $item) -Recurse
}
Copy-Item -LiteralPath (Join-Path $repo 'LICENSE') -Destination (Join-Path $stage 'LICENSE')
$licenseFiles = @(
    @{ Source = (Join-Path $qtBase 'Licenses\LICENSE'); Target = 'licenses\qt\LICENSE' },
    @{ Source = (Join-Path $qtBase 'Licenses\Copyright.txt'); Target = 'licenses\qt\Copyright.txt' },
    @{ Source = (Join-Path $mingw '..\licenses\gcc\COPYING.RUNTIME'); Target = 'licenses\mingw\gcc\COPYING.RUNTIME' },
    @{ Source = (Join-Path $mingw '..\licenses\gcc\COPYING3'); Target = 'licenses\mingw\gcc\COPYING3' },
    @{ Source = (Join-Path $mingw '..\licenses\winpthreads\COPYING'); Target = 'licenses\mingw\winpthreads\COPYING' },
    @{ Source = (Join-Path $mingw '..\licenses\mingw-w64\COPYING.MinGW-w64-runtime.txt'); Target = 'licenses\mingw\mingw-w64\COPYING.MinGW-w64-runtime.txt' }
)
foreach ($license in $licenseFiles) {
    if (-not (Test-Path -LiteralPath $license.Source -PathType Leaf)) { throw "Не найден лицензионный файл $($license.Source)" }
    $target = Join-Path $stage $license.Target
    New-Item -ItemType Directory -Force -Path (Split-Path $target -Parent) | Out-Null
    Copy-Item -LiteralPath $license.Source -Destination $target
}
Get-ChildItem -LiteralPath $build -File -Filter '*.dll' | ForEach-Object {
    Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $stage $_.Name)
}
foreach ($directory in @('platforms', 'imageformats', 'iconengines', 'styles', 'networkinformation', 'tls', 'generic')) {
    $source = Join-Path $build $directory
    if (Test-Path -LiteralPath $source -PathType Container) {
        Copy-Item -LiteralPath $source -Destination (Join-Path $stage $directory) -Recurse
    }
}
Rename-Item -LiteralPath (Join-Path $stage 'aegis.exe') -NewName 'Aegis.exe'

$installedFiles = Get-ChildItem -LiteralPath $stage -File -Recurse | Where-Object { $_.Name -ne 'AegisSetupUi.exe' } | Sort-Object { $_.FullName.Substring($stage.Length + 1).Replace('\', '/') }
$innoStage = Join-Path $repo "out\qt-installer-inno-$stamp"
New-Item -ItemType Directory -Path $innoStage | Out-Null
foreach ($file in $installedFiles) {
    $relative = $file.FullName.Substring($stage.Length + 1)
    $destination = Join-Path $innoStage $relative
    New-Item -ItemType Directory -Force -Path (Split-Path $destination -Parent) | Out-Null
    Copy-Item -LiteralPath $file.FullName -Destination $destination
}
$manifest = Join-Path $stage 'aegis-payload.manifest'
Set-Content -LiteralPath $manifest -Value 'AEGIS_PACKAGE_MANIFEST_1' -Encoding ascii
foreach ($file in $installedFiles) {
    $relative = $file.FullName.Substring($stage.Length + 1).Replace('\', '/')
    $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    Add-Content -LiteralPath $manifest -Value "$hash`t$relative" -Encoding ascii
}

$makecab = Join-Path $env:SystemRoot 'System32\makecab.exe'
$expand = Join-Path $env:SystemRoot 'System32\expand.exe'
if (-not (Test-Path -LiteralPath $makecab) -or -not (Test-Path -LiteralPath $expand)) { throw 'Не найдены встроенные средства Windows makecab.exe/expand.exe.' }
$cab = Join-Path $stage 'AegisPayload.cab'
$ddf = Join-Path $stage 'AegisPayload.ddf'
$ddfLines = @(
    '.OPTION EXPLICIT',
    '.Set CabinetNameTemplate=AegisPayload.cab',
    '.Set DiskDirectoryTemplate=.',
    '.Set Cabinet=ON',
    '.Set Compress=ON',
    '.Set CompressionType=MSZIP',
    '.Set MaxDiskSize=0'
)
foreach ($file in Get-ChildItem -LiteralPath $stage -File -Recurse | Where-Object { $_.FullName -ne $cab -and $_.FullName -ne $ddf }) {
    $relative = $file.FullName.Substring($stage.Length + 1)
    $ddfLines += ('"{0}" "{1}"' -f $file.FullName, $relative)
}
Set-Content -LiteralPath $ddf -Value $ddfLines -Encoding ascii
Push-Location $stage
try { & $makecab /F $ddf *> $null } finally { Pop-Location }
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $cab)) { throw 'Не удалось создать CAB с содержимым установщика.' }

$setupBase = Join-Path $build 'AegisSetup.exe'
$output = [System.IO.File]::Open($setupPath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
try {
    $inStream = [System.IO.File]::OpenRead($setupBase)
    try { $inStream.CopyTo($output) } finally { $inStream.Dispose() }
    $inStream = [System.IO.File]::OpenRead($cab)
    try { $inStream.CopyTo($output) } finally { $inStream.Dispose() }
    $writer = [System.IO.BinaryWriter]::new($output, [System.Text.Encoding]::ASCII, $true)
    $writer.Write([UInt64](Get-Item -LiteralPath $cab).Length)
    $writer.Write([System.Text.Encoding]::ASCII.GetBytes('AEGISCAB'))
    $writer.Flush()
    $writer.Dispose()
} finally { $output.Dispose() }

$selfTest = Start-Process -FilePath $setupPath -ArgumentList '--verify-package' -Wait -PassThru -NoNewWindow
if ($selfTest.ExitCode -ne 0) { throw 'Проверка самораспаковки встроенным bootstrap завершилась ошибкой.' }

$innoCandidates = @('C:\Program Files\Inno Setup 7\ISCC.exe', 'C:\Program Files (x86)\Inno Setup 6\ISCC.exe')
$innoCompiler = $innoCandidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
if (-not $innoCompiler) { throw 'Не найден Inno Setup 6 или 7; парный Inno-установщик не собран.' }
$innoScript = Join-Path $repo 'installer\windows\Aegis.iss'
$versionDefine = "--define=AppVersion=$Version"
$stageDefine = '--define=AppStageDir="' + $innoStage + '"'
& $innoCompiler $versionDefine $stageDefine $innoScript
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $innoPath -PathType Leaf)) { throw 'Сборка Inno-установщика завершилась ошибкой.' }

# Проверяем CAB встроенным распаковщиком, манифест и SHA-256 каждого устанавливаемого файла.
$verification = Join-Path $stage 'verification'
New-Item -ItemType Directory -Path $verification | Out-Null
& $expand -F:* $cab $verification | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Проверочная распаковка CAB завершилась ошибкой.' }
$verifyManifest = Join-Path $verification 'aegis-payload.manifest'
foreach ($line in Get-Content -LiteralPath $verifyManifest) {
    if ($line -eq 'AEGIS_PACKAGE_MANIFEST_1') { continue }
    $parts = $line -split "`t", 2
    if ($parts.Count -ne 2) { throw 'Повреждён манифест тестового пакета.' }
    $filePath = Join-Path $verification $parts[1].Replace('/', '\')
    if (-not (Test-Path -LiteralPath $filePath -PathType Leaf)) { throw "В CAB отсутствует файл $($parts[1])" }
    $actual = (Get-FileHash -LiteralPath $filePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $parts[0]) { throw "SHA-256 не совпал: $($parts[1])" }
}

New-Item -ItemType Directory -Force -Path $release | Out-Null
$notes = @"
# Aegis $Version — предварительная сборка для изолированной VM

Оба неподписанных установщика предназначены только для тестирования в виртуальной машине. Не распространять и не устанавливать на рабочую систему.

`$setupName` — установщик Qt, работает от имени текущего пользователя и ставит Aegis в `%LOCALAPPDATA%\Programs\Aegis`. `$innoName` — альтернативный установщик Inno Setup с обычным запросом UAC и установкой в Program Files. Qt-манифест проверяет SHA-256 файлов пакета, но не удостоверяет издателя.

Ограничения: защитный драйвер не устанавливается; постоянная защита Windows не заявляется; реальное поведение установщика и удаления на чистой Windows и восстановление после внезапного отключения питания требуют ручной проверки в VM. Qt и MinGW runtime включены в пакет. Системные настройки Microsoft Defender не меняются.
"@
$notesPath = Join-Path $release "RELEASE-NOTES-$Version-TEST-VM.md"
Set-Content -LiteralPath $notesPath -Value $notes -Encoding utf8
 $noticePath = Join-Path $release "TEST-VM-ONLY-$Version.txt"
Set-Content -LiteralPath $noticePath -Value 'НЕ ПУБЛИКОВАТЬ. Оба неподписанных установщика предназначены только для изолированной тестовой виртуальной машины.' -Encoding utf8
$qtHash = (Get-FileHash -LiteralPath $setupPath -Algorithm SHA256).Hash.ToLowerInvariant()
$innoHash = (Get-FileHash -LiteralPath $innoPath -Algorithm SHA256).Hash.ToLowerInvariant()
Set-Content -LiteralPath (Join-Path $release "SHA256SUMS-$Version.txt") -Value @("$qtHash *$setupName", "$innoHash *$innoName") -Encoding ascii
Write-Output "Сборка готова (локально, не опубликована): $setupPath и $innoPath"
Write-Output "SHA-256 Qt: $qtHash"
Write-Output "SHA-256 Inno: $innoHash"
Write-Output "Протокол и предупреждение: $notesPath, $noticePath"
