$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$script = Join-Path $repoRoot 'installer\windows\Aegis.iss'
$stage = Join-Path $repoRoot 'release\Aegis-Windows-0.2.2-preview\Aegis.exe'
$compilerCandidates = @(
    'C:\Program Files\Inno Setup 7\ISCC.exe',
    'C:\Program Files (x86)\Inno Setup 6\ISCC.exe'
)
$compiler = $compilerCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1

if (-not (Test-Path $script)) { throw "Не найден сценарий Inno Setup: $script" }
if (-not (Test-Path $stage)) { throw "Нет собранной GUI-сборки для установки: $stage" }
if (-not $compiler) { throw 'Компилятор Inno Setup не найден.' }

& $compiler $script
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
