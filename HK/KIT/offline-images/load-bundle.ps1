param(
    [string]$BundleDirectory = (Join-Path $PSScriptRoot 'bundle'),
    [switch]$VerifyOnly,
    [string]$PythonCommand = 'python'
)

$ErrorActionPreference = 'Stop'
$tool = Join-Path $PSScriptRoot 'bundle_tool.py'
$action = if ($VerifyOnly) { 'verify' } else { 'load' }
& $PythonCommand $tool $action --bundle ([System.IO.Path]::GetFullPath($BundleDirectory))
if ($LASTEXITCODE -ne 0) { throw "Le contrôle du bundle a échoué avec le code $LASTEXITCODE" }

