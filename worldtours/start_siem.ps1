$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot

$python = Get-Command python -ErrorAction Stop
& $python.Source (Join-Path $PSScriptRoot 'manage.py') runserver
exit $LASTEXITCODE
