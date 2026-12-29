param(
    [string]$QtRoot = 'C:\Qt\6.12.1\mingw_64',
    [string]$Version = '0.3.4-preview'
)

$ErrorActionPreference = 'Stop'
$builder = Join-Path $PSScriptRoot 'build_qt_prerelease.ps1'
if (-not (Test-Path -LiteralPath $builder -PathType Leaf)) {
    throw "Не найден общий сценарий сборки установщиков: $builder"
}

& $builder -QtRoot $QtRoot -Version $Version
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
