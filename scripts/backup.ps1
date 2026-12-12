param(
  [string]$Destination = '.\backups'
)
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $projectRoot

$netTcpCommand = Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue
if ($netTcpCommand -and (Get-NetTCPConnection -State Listen -LocalPort 4173 -ErrorAction SilentlyContinue)) {
  throw 'Stop the ARES X server before backing up so SQLite and evidence files are captured consistently.'
}
if (-not (Test-Path -LiteralPath '.\data')) { throw 'No data folder exists yet.' }
$destinationPath = [System.IO.Path]::GetFullPath((Join-Path $projectRoot $Destination))
New-Item -ItemType Directory -Force -Path $destinationPath | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$archive = Join-Path $destinationPath "ares-x-$stamp.zip"
Compress-Archive -Path '.\data\*' -DestinationPath $archive -CompressionLevel Optimal
Write-Host "Backup created: $archive"
