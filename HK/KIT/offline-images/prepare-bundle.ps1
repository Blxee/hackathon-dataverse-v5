param(
    [string]$OutputDirectory = (Join-Path $PSScriptRoot 'bundle'),
    [string]$PythonCommand = 'python'
)

$ErrorActionPreference = 'Stop'
$tool = Join-Path $PSScriptRoot 'bundle_tool.py'
& $PythonCommand $tool prepare --output ([System.IO.Path]::GetFullPath($OutputDirectory))
if ($LASTEXITCODE -ne 0) { throw "La préparation du bundle a échoué avec le code $LASTEXITCODE" }

