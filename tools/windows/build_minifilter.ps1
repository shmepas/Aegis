param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Debug'
)

$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$driverRoot = Join-Path $repoRoot 'monitoring\windows\minifilter'
$wdkRoot = 'C:\Program Files (x86)\Windows Kits\10'
$wdkVersion = '10.0.28000.0'
$vsInstall = 'C:\Program Files\Microsoft Visual Studio\2022\Community'
$vcvars = Join-Path $vsInstall 'VC\Auxiliary\Build\vcvarsall.bat'
$wdkInclude = Join-Path $wdkRoot "Include\$wdkVersion"
$wdkLibraries = Join-Path $wdkRoot "Lib\$wdkVersion\km\x64"
$inf2cat = Join-Path $wdkRoot "bin\$wdkVersion\x86\Inf2Cat.exe"

if (-not (Test-Path $driverRoot)) { throw "Не найден каталог драйвера: $driverRoot" }
if (-not (Test-Path (Join-Path $wdkInclude 'km\fltKernel.h'))) {
    throw "Не найдены заголовки WDK $wdkVersion. Установи WDK для Windows 10/11."
}
if (-not (Test-Path (Join-Path $wdkLibraries 'FltMgr.lib'))) { throw 'Не найдена библиотека FltMgr.lib.' }
if (-not (Test-Path $vcvars)) { throw "Не найден компилятор Visual Studio: $vcvars" }
if (-not (Test-Path $inf2cat)) { throw "Не найдена утилита Inf2Cat: $inf2cat" }

$output = Join-Path $driverRoot "out\$Configuration"
$objects = Join-Path $driverRoot "out\obj\$Configuration"
New-Item -ItemType Directory -Force -Path $output, $objects | Out-Null
$objectFile = Join-Path $objects 'aegis_minifilter.obj'
$driverFile = Join-Path $output 'AegisFilter.sys'
$pdbFile = Join-Path $output 'AegisFilter.pdb'
$serviceObject = Join-Path $objects 'aegis_filter_service.obj'
$serviceFile = Join-Path $output 'AegisFilterService.exe'
$serviceSource = Join-Path $repoRoot 'monitoring\windows\process\aegis_filter_service.cpp'
$sdkVersion = '10.0.26100.0'
$sdkInclude = Join-Path $wdkRoot "Include\$sdkVersion"
$sdkLibraries = Join-Path $wdkRoot "Lib\$sdkVersion\um\x64"
$compileOptimization = if ($Configuration -eq 'Release') { '/O2 /Ob2' } else { '/Od' }
$linkOptimization = if ($Configuration -eq 'Release') { '/OPT:REF /OPT:ICF' } else { '/OPT:NOREF /OPT:NOICF' }
foreach ($generated in @($objectFile, $driverFile, $pdbFile, $serviceObject, $serviceFile)) {
    if (Test-Path $generated) { Remove-Item -LiteralPath $generated -Force }
}

$commands = @(
    'call "' + $vcvars + '" x64 && cl.exe /nologo /c /W4 /WX /wd4324 /kernel /GS /Zl /GR- /EHs-c- ' + $compileOptimization +
        ' /D_AMD64_ /DAMD64 /D_WIN64 /D_WIN32_WINNT=0x0A00 /I"' + (Join-Path $wdkInclude 'km') +
        '" /I"' + (Join-Path $wdkInclude 'shared') + '" /I"' + $driverRoot + '" /Fo"' + $objectFile +
        '" "' + (Join-Path $driverRoot 'aegis_minifilter.c') + '" && link.exe /nologo /driver /subsystem:native /entry:GsDriverEntry /machine:x64 /nodefaultlib /dynamicbase /nxcompat ' +
        $linkOptimization + ' /out:"' + $driverFile + '" /pdb:"' + $pdbFile + '" /libpath:"' + $wdkLibraries +
        '" "' + $objectFile + '" ntoskrnl.lib hal.lib FltMgr.lib bufferoverflowfastfailk.lib'
)
& cmd.exe /d /s /c $commands[0]
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
if (-not (Test-Path $driverFile)) { throw 'Компилятор не создал AegisFilter.sys.' }

$serviceCommand = 'call "' + $vcvars + '" x64 && cl.exe /nologo /c /std:c++20 /EHsc /W4 /WX /utf-8 /DUNICODE /D_UNICODE /D_WIN32_WINNT=0x0A00 ' + $compileOptimization +
    ' /I"' + (Join-Path $sdkInclude 'um') + '" /I"' + (Join-Path $sdkInclude 'shared') + '" /I"' + (Join-Path $sdkInclude 'ucrt') +
    '" /I"' + $driverRoot + '" /Fo"' + $serviceObject + '" "' + $serviceSource + '" && link.exe /nologo /subsystem:console /machine:x64 ' +
    $linkOptimization + ' /out:"' + $serviceFile + '" /libpath:"' + $sdkLibraries + '" "' + $serviceObject + '" FltLib.lib Advapi32.lib'
& cmd.exe /d /s /c $serviceCommand
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
if (-not (Test-Path $serviceFile)) { throw 'Компилятор не создал AegisFilterService.exe.' }

Copy-Item (Join-Path $driverRoot 'AegisFilter.inf') (Join-Path $output 'AegisFilter.inf') -Force
& $inf2cat "/driver:$output" /os:10_X64
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
