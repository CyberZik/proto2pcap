$ErrorActionPreference = "Stop"

$projectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location -LiteralPath $projectRoot

$env:UV_PYTHON_INSTALL_DIR = Join-Path $projectRoot ".uv-python"
uv --cache-dir (Join-Path $projectRoot ".uv-cache") run --no-lock --python 3.11 proto2pcap-ui
