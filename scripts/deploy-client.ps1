<#
.SYNOPSIS
  One-click AgentGuard endpoint deploy (Windows / PowerShell).

.DESCRIPTION
  Builds the daemon, writes a config (optionally with signed auto-update
  enabled), exports the local CA, prints trust + hijack hints, and can start
  the daemon.

.PARAMETER ManifestUrl
  Update manifest URL (enables signed auto-update; requires -PublicKey).

.PARAMETER PublicKey
  Base64 Ed25519 public key OR path to a .pub file.

.PARAMETER DataDir
  Data dir for CA / vault / config. Default: $HOME\.agentguard

.PARAMETER ProxyAddr
  Proxy listen address. Default: 127.0.0.1:8899 (daemon default).

.PARAMETER Run
  Run the daemon (foreground) after configuring.

.EXAMPLE
  scripts\deploy-client.ps1 -ManifestUrl https://updates.example.com/manifest.json -PublicKey .\dist\agentguard-update.pub -Run
#>
[CmdletBinding()]
param(
  [string]$ManifestUrl = "",
  [string]$PublicKey   = "",
  [string]$DataDir     = "",
  [string]$ProxyAddr   = "",
  [switch]$Run
)

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$Root = (Resolve-Path (Join-Path $ScriptDir "..")).Path

if (-not $DataDir) { $DataDir = Join-Path $HOME ".agentguard" }

if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
  throw "'go' not found on PATH"
}

# 1. Build the daemon into bin\.
$Ext = if ((& go env GOOS) -eq "windows") { ".exe" } else { "" }
New-Item -ItemType Directory -Force -Path (Join-Path $Root "bin") | Out-Null
$Bin = Join-Path $Root ("bin\agentguard" + $Ext)
Write-Host "==> building agentguard -> $Bin"
Push-Location $Root
try { & go build -o $Bin ./cmd/agentguard } finally { Pop-Location }

# 2. Prepare data dir + absolute config path.
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
$DataDir = (Resolve-Path $DataDir).Path
$Config = Join-Path $DataDir "agentguard.json"

# 3. Resolve the public key (accept a file path or a raw base64 string).
$UpdateEnabled = $false
if ($ManifestUrl -or $PublicKey) {
  if (-not ($ManifestUrl -and $PublicKey)) {
    throw "-ManifestUrl and -PublicKey must be given together"
  }
  if (Test-Path $PublicKey) {
    $PublicKey = (Get-Content $PublicKey -Raw) -replace '\s', ''
  }
  $UpdateEnabled = $true
}

# 4. Build the config object. Only the fields we set are listed; agentguard
#    fills the rest with defaults (Load starts from Default() then overlays).
$cfg = [ordered]@{}
if ($ProxyAddr) { $cfg["proxy_addr"] = $ProxyAddr }
$cfg["update"] = [ordered]@{
  enabled        = $UpdateEnabled
  manifest_url   = $ManifestUrl
  public_key     = $PublicKey
  interval_hours = 24
  apply_binary   = $true
  apply_config   = $true
  config_path    = $Config
}

Write-Host "==> writing config -> $Config"
$cfg | ConvertTo-Json -Depth 6 | Set-Content -Path $Config -Encoding utf8

# 5. Validate the config (Load validates; scanning empty stdin is a no-op).
Write-Host "==> validating config"
"" | & $Bin scan -config $Config *> $null
if ($LASTEXITCODE -ne 0) { throw "config failed validation" }

# 6. Export the local CA and print trust instructions.
$Ca = Join-Path $DataDir "agentguard-ca.pem"
Write-Host "==> exporting CA -> $Ca"
& $Bin ca -data $DataDir -out $Ca

Write-Host ""
Write-Host "Trust the CA so HTTPS LLM traffic can be inspected:"
Write-Host "  certutil -addstore -f Root `"$Ca`"    # or -user for current user only"

Write-Host ""
Write-Host "Endpoint ready. Useful commands:"
Write-Host "  Start daemon : `"$Bin`" run -config `"$Config`" -data `"$DataDir`""
Write-Host "  Hijack (CLI) : `"$Bin`" hijack -config `"$Config`" -data `"$DataDir`" -- <your-agent> ..."
Write-Host "  Hijack (GUI) : `"$Bin`" hijack -config `"$Config`" -data `"$DataDir`" -detach -- <editor>"
if ($UpdateEnabled) {
  Write-Host "  Update now   : `"$Bin`" update -config `"$Config`" -data `"$DataDir`""
  Write-Host "  Auto-update  : enabled (manifest: $ManifestUrl)"
} else {
  Write-Host "  Auto-update  : disabled (pass -ManifestUrl and -PublicKey to enable)"
}

# 7. Optionally run the daemon.
if ($Run) {
  Write-Host ""
  Write-Host "==> starting daemon (Ctrl+C to stop)"
  & $Bin run -config $Config -data $DataDir
}
