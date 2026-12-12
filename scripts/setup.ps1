$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $projectRoot

$node = Get-Command node -ErrorAction SilentlyContinue
if (-not $node) {
  throw 'Node.js 24 or newer is required. Install the current Node.js LTS release, then rerun this script.'
}
$versionText = (& node --version).TrimStart('v')
$version = [version]$versionText
if ($version.Major -lt 24) {
  throw "Node.js 24 or newer is required. Detected $versionText."
}

if (-not (Test-Path -LiteralPath '.env')) {
  Copy-Item -LiteralPath '.env.example' -Destination '.env'
  Write-Host 'Created .env from .env.example.'
}
New-Item -ItemType Directory -Force -Path 'data','data/evidence' | Out-Null
Write-Host 'ARES X setup is ready. Start the application with: npm start'
