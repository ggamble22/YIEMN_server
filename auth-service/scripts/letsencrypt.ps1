<#
.SYNOPSIS
  Get a free, trusted HTTPS certificate from Let's Encrypt and keep it renewed.
  Windows/PowerShell version of scripts/letsencrypt.sh (same steps).

.EXAMPLE
  .\scripts\letsencrypt.ps1 api.example.com you@example.com -Staging   # test run first
  .\scripts\letsencrypt.ps1 api.example.com you@example.com            # real certificate

.NOTES
  Before running: the domain's DNS must point at this machine's public IP, and
  ports 80 and 443 must reach it (Windows Firewall, router port forwarding).
  If PowerShell blocks the script, run once:
    Set-ExecutionPolicy -Scope Process Bypass
#>
param(
  [Parameter(Mandatory = $true, Position = 0)][string]$Domain,
  [Parameter(Mandatory = $true, Position = 1)][string]$Email,
  [switch]$Staging
)
$ErrorActionPreference = 'Continue'   # check native exit codes ourselves

function Fail($msg) { Write-Host $msg -ForegroundColor Red; exit 1 }
function Invoke-Docker {
  & docker @args
  if ($LASTEXITCODE -ne 0) { Fail "docker $($args -join ' ') failed (exit $LASTEXITCODE)." }
}

if ($Domain -notmatch '\.') { Fail "'$Domain' doesn't look like a domain name." }
if ($Email -notmatch '^[^@\s]+@[^@\s]+\.[^@\s]+$') { Fail "'$Email' doesn't look like an email address." }
Set-Location (Join-Path $PSScriptRoot '..')   # the auth-service folder
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { Fail 'Docker is not installed.' }
& docker compose version *> $null
if ($LASTEXITCODE -ne 0) { Fail 'Docker Compose v2 is required (start Docker Desktop).' }

# ---- 1. .env ----
$envPath = Join-Path (Get-Location) '.env'
$lines = [System.Collections.Generic.List[string]]::new()
if (Test-Path $envPath) { (Get-Content $envPath) | ForEach-Object { $lines.Add($_.TrimEnd("`r")) } }
function Has-Key($k) { [bool]($lines | Where-Object { $_ -like "$k=*" }) }
function Set-Key($k, $v) {
  $keep = @($lines | Where-Object { $_ -notlike "$k=*" })
  $lines.Clear(); $keep | ForEach-Object { $lines.Add($_) }; $lines.Add("$k=$v")
}
function New-Secret {
  $bytes = New-Object byte[] 48
  [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
  ([Convert]::ToBase64String($bytes) -replace '[/+=]', '').Substring(0, 48)
}

# Coming from a staging (test) certificate? Replace it even though it's still valid.
$renew = '--keep-until-expiring'
if (-not $Staging -and ($lines -contains 'LETSENCRYPT_STAGING=true')) { $renew = '--force-renewal' }

if (-not (Has-Key 'JWT_SECRET'))  { Set-Key 'JWT_SECRET'  (New-Secret) }
if (-not (Has-Key 'ADMIN_TOKEN')) { Set-Key 'ADMIN_TOKEN' (New-Secret) }
Set-Key 'COMPOSE_PATH_SEPARATOR' ':'
Set-Key 'COMPOSE_FILE' 'docker-compose.yml:docker-compose.letsencrypt.yml'
Set-Key 'LETSENCRYPT_DOMAIN' $Domain
Set-Key 'LETSENCRYPT_STAGING' $(if ($Staging) { 'true' } else { 'false' })
# UTF-8 without BOM and LF line endings, so Docker Compose reads it cleanly.
[System.IO.File]::WriteAllText($envPath, (($lines -join "`n") + "`n"))
Write-Host '✓ .env ready (Docker Compose now uses the Let''s Encrypt setup)' -ForegroundColor Green

# ---- 2. certificate ----
& docker compose stop certbot *> $null   # frees port 80 if a renewer is running
$note = if ($Staging) { ' (STAGING: test certificate, not trusted by browsers)' } else { '' }
Write-Host "→ Requesting a certificate for $Domain$note..."
$certArgs = @('compose', 'run', '--rm', '--service-ports', '--entrypoint', 'certbot', 'certbot',
  'certonly', '--standalone', '--non-interactive', '--agree-tos', '--no-eff-email',
  '--email', $Email, '-d', $Domain, '--cert-name', $Domain, $renew,
  '--deploy-hook', 'sh /hooks/deploy.sh')
if ($Staging) { $certArgs += '--staging' }
Invoke-Docker @certArgs

# Copy it into place even if certbot kept an existing, still-valid certificate.
Invoke-Docker compose run --rm --entrypoint sh -e "RENEWED_LINEAGE=/etc/letsencrypt/live/$Domain" certbot /hooks/deploy.sh
Write-Host '✓ Certificate installed' -ForegroundColor Green

# ---- 3. start ----
Invoke-Docker compose up -d --build
Write-Host ''
Write-Host "✓ Done. https://$Domain is served with the Let's Encrypt certificate." -ForegroundColor Green
Write-Host '  Renewal is automatic while the stack is running (check: docker compose logs certbot).'
Write-Host "  Test:  curl.exe https://$Domain/healthz"
Write-Host '  Admin dashboard on this machine: http://localhost:9090/admin  (ADMIN_TOKEN is in .env)'
