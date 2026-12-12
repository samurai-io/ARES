param(
  [Parameter(Mandatory = $true)]
  [string]$ArchivePath
)
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $projectRoot

$netTcpCommand = Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue
if ($netTcpCommand -and (Get-NetTCPConnection -State Listen -LocalPort 4173 -ErrorAction SilentlyContinue)) {
  throw 'Stop the ARES X server before restoring data.'
}
$archiveFullPath = (Resolve-Path -LiteralPath $ArchivePath).Path
$stagingPath = Join-Path $projectRoot '.restore-staging'
$timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$currentPath = Join-Path $projectRoot "data-before-restore-$timestamp"
$currentMoved = $false
if (Test-Path -LiteralPath $stagingPath) { throw "Staging path already exists: $stagingPath" }
New-Item -ItemType Directory -Path $stagingPath | Out-Null
try {
  Expand-Archive -LiteralPath $archiveFullPath -DestinationPath $stagingPath
  if (-not (Test-Path -LiteralPath (Join-Path $stagingPath 'ares-x.sqlite'))) {
    throw 'The archive does not contain ares-x.sqlite at its root.'
  }
  if (Test-Path -LiteralPath '.\data') { Move-Item -LiteralPath '.\data' -Destination $currentPath; $currentMoved = $true }
  Move-Item -LiteralPath $stagingPath -Destination '.\data'
  Write-Host "Data restored. The previous data folder is preserved at: $currentPath"
}
catch {
  if (Test-Path -LiteralPath $stagingPath) { Remove-Item -LiteralPath $stagingPath -Recurse -Force }
  if ($currentMoved -and -not (Test-Path -LiteralPath '.\data') -and (Test-Path -LiteralPath $currentPath)) {
    Move-Item -LiteralPath $currentPath -Destination '.\data'
  }
  throw
}
