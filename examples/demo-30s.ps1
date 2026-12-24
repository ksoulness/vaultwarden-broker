# 30 second mock demo: no config, no credentials, no network.
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$env:PYTHONPATH = Join-Path $repo 'src'
$env:PYTHONIOENCODING = 'utf-8'
Set-Location $repo
python -m vaultbroker.cli demo
