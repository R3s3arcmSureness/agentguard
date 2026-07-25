<#
.SYNOPSIS
  One-click AgentGuard update server (Windows / PowerShell).

.DESCRIPTION
  Builds signed release binaries for every target platform, (re)uses an Ed25519
  signing keypair, signs each artifact, writes a manifest.json, and optionally
  serves the result over HTTP for local testing.

  The output directory becomes a ready-to-host update repository: put it behind
  an HTTPS server in production. The private key (agentguard-update.key) stays
  in the output dir and MUST NEVER be published or committed.

.PARAMETER Version
  Release version written into the manifest. Default: `agentguard version`.

.PARAMETER OutDir
  Output directory for artifacts + manifest. Default: .\dist

.PARAMETER BaseUrl
  Base URL the artifacts will be served from (used for manifest "url" fields).
  Default: a REPLACE_ME placeholder, or http://localhost:PORT when -Serve is set.

.PARAMETER Config
  Also publish a signed client config (path to a JSON config).

.PARAMETER Serve
  After building, serve OutDir over HTTP for LOCAL TESTING ONLY (needs python).

.PARAMETER Port
  Port for -Serve (default 8080).

.EXAMPLE
  scripts\deploy-server.ps1 -BaseUrl https://updates.example.com -Config configs\agentguard.json
#>
[CmdletBinding()]
param(
  [string]$Version = "",
  [string]$OutDir  = "",
  [string]$BaseUrl = "",
  [string]$Config  = "",
  [switch]$Serve,
  [int]$Port = 8080
)

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$Root = (Resolve-Path (Join-Path $ScriptDir "..")).Path

if (-not $OutDir) { $OutDir = Join-Path $Root "dist" }

# Target platforms baked into every release. All are pure-Go cross builds.
$Platforms = @(
  "linux/amd64",
  "linux/arm64",
  "darwin/amd64",
  "darwin/arm64",
  "windows/amd64"
)

if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
  throw "'go' not found on PATH"
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$OutDir = (Resolve-Path $OutDir).Path

Write-Host "==> AgentGuard update server build"
Write-Host "    repo:   $Root"
Write-Host "    output: $OutDir"

# 1. Build a host binary used to keygen/sign locally.
$HostExt = if ((& go env GOOS) -eq "windows") { ".exe" } else { "" }
$HostBin = Join-Path $OutDir (".agentguard-host" + $HostExt)
Write-Host "==> building host tool"
Push-Location $Root
try { & go build -o $HostBin ./cmd/agentguard } finally { Pop-Location }

# 2. Resolve version.
if (-not $Version) {
  $Version = ((& $HostBin version) -split '\s+')[1]
}
Write-Host "    version: $Version"

# 3. Reuse or create the signing keypair.
$Key = Join-Path $OutDir "agentguard-update.key"
$Pub = Join-Path $OutDir "agentguard-update.pub"
if ((Test-Path $Key) -and (Test-Path $Pub)) {
  Write-Host "==> reusing existing signing keypair"
} else {
  Write-Host "==> generating signing keypair"
  & $HostBin update-keygen -out (Join-Path $OutDir "agentguard-update")
}

# 4. Resolve base URL.
if (-not $BaseUrl) {
  if ($Serve) { $BaseUrl = "http://localhost:$Port" } else { $BaseUrl = "REPLACE_WITH_HTTPS_BASE_URL" }
}
$BaseUrl = $BaseUrl.TrimEnd('/')

function Get-Signature([string]$File) {
  $lines = & $HostBin update-sign -key $Key $File
  $sha = (($lines | Select-String '^sha256:').ToString() -split '\s+')[-1]
  $sig = (($lines | Select-String '^signature:').ToString() -split '\s+')[-1]
  return @{ sha256 = $sha; signature = $sig }
}

# 5. Cross-compile + sign each platform.
Write-Host "==> building + signing artifacts"
$binaries = [ordered]@{}
foreach ($p in $Platforms) {
  $os, $arch = $p.Split('/')
  $name = "agentguard-$os-$arch"
  if ($os -eq "windows") { $name = "$name.exe" }
  $out = Join-Path $OutDir $name
  Write-Host "    - $p -> $name"
  Push-Location $Root
  try {
    $env:GOOS = $os; $env:GOARCH = $arch
    & go build -o $out ./cmd/agentguard
  } finally {
    Remove-Item Env:GOOS, Env:GOARCH -ErrorAction SilentlyContinue
    Pop-Location
  }
  $s = Get-Signature $out
  $binaries["$os/$arch"] = [ordered]@{
    url       = "$BaseUrl/$name"
    sha256    = $s.sha256
    signature = $s.signature
    version   = $Version
  }
}

# 6. Assemble manifest object.
$manifest = [ordered]@{
  version  = $Version
  binaries = $binaries
}

# 7. Optional signed config.
if ($Config) {
  if (-not (Test-Path $Config)) { throw "config '$Config' not found" }
  Write-Host "==> signing client config"
  Copy-Item $Config (Join-Path $OutDir "client-config.json") -Force
  $s = Get-Signature (Join-Path $OutDir "client-config.json")
  $manifest["config"] = [ordered]@{
    url       = "$BaseUrl/client-config.json"
    sha256    = $s.sha256
    signature = $s.signature
  }
}

# 8. Write manifest.json.
$Manifest = Join-Path $OutDir "manifest.json"
$manifest | ConvertTo-Json -Depth 6 | Set-Content -Path $Manifest -Encoding utf8
Write-Host "==> wrote $Manifest"

Write-Host ""
Write-Host "Done. Client 'update.public_key' value (base64):"
Write-Host ("  " + (Get-Content $Pub -Raw).Trim())
Write-Host ""
Write-Host "Manifest URL to configure on clients:"
Write-Host "  $BaseUrl/manifest.json"
Write-Host ""
Write-Host "IMPORTANT: keep $Key secret - never commit or publish it."

# 9. Optional local HTTP server for testing.
if ($Serve) {
  Write-Host ""
  Write-Host "==> serving $OutDir at http://localhost:$Port (LOCAL TESTING ONLY; use HTTPS in production)"
  $py = Get-Command python -ErrorAction SilentlyContinue
  if (-not $py) { $py = Get-Command python3 -ErrorAction SilentlyContinue }
  if ($py) {
    & $py.Source -m http.server $Port --directory $OutDir
  } else {
    Write-Warning "python not found; host '$OutDir' with your own HTTPS server."
    exit 1
  }
}
