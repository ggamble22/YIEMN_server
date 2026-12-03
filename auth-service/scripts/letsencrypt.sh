#!/usr/bin/env bash
# Get a free, trusted HTTPS certificate from Let's Encrypt and keep it renewed.
#
#   ./scripts/letsencrypt.sh <domain> <email> [--staging]
#
#   ./scripts/letsencrypt.sh api.example.com you@example.com --staging   # test run first
#   ./scripts/letsencrypt.sh api.example.com you@example.com             # real certificate
#
# Before running:
#   - <domain>'s DNS points at this machine's public IP address.
#   - Ports 80 and 443 reach this machine (firewall / router / cloud security group).
#
# What it does:
#   1. Creates .env with strong JWT_SECRET / ADMIN_TOKEN (keeps any you already
#      have) and points Docker Compose at docker-compose.letsencrypt.yml.
#   2. Gets the certificate (Let's Encrypt checks you control the domain over port 80).
#   3. Starts everything. The `certbot` service then renews automatically, and
#      auth-service loads each renewed certificate without a restart.
#
# Use --staging first: Let's Encrypt limits real certificates to a few per week
# per domain, and staging lets you test without using them up. Staging
# certificates aren't trusted by browsers; run again without --staging after.
set -euo pipefail

usage() { sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 1; }

DOMAIN="" EMAIL="" STAGING=""
for arg in "$@"; do
  case "$arg" in
    --staging) STAGING="--staging" ;;
    -h|--help) usage ;;
    -*) echo "Unknown option: $arg" >&2; usage ;;
    *) if [ -z "$DOMAIN" ]; then DOMAIN="$arg"; elif [ -z "$EMAIL" ]; then EMAIL="$arg"; else usage; fi ;;
  esac
done
[ -n "$DOMAIN" ] && [ -n "$EMAIL" ] || usage
case "$DOMAIN" in *.*) ;; *) echo "'$DOMAIN' doesn't look like a domain name." >&2; exit 1 ;; esac
case "$EMAIL" in *@*.*) ;; *) echo "'$EMAIL' doesn't look like an email address." >&2; exit 1 ;; esac

cd "$(dirname "$0")/.."   # the auth-service folder
command -v docker >/dev/null || { echo "Docker is not installed." >&2; exit 1; }
docker compose version >/dev/null 2>&1 || { echo "Docker Compose v2 is required." >&2; exit 1; }

# ---- 1. .env ----
touch .env
env_has() { grep -q "^$1=" .env; }
env_set() { # replace or append KEY=VALUE
  if env_has "$1"; then
    grep -v "^$1=" .env > .env.tmp && mv .env.tmp .env
  fi
  printf '%s=%s\n' "$1" "$2" >> .env
}
secret() { head -c 48 /dev/urandom | base64 | tr -d '\n/+=' | cut -c1-48; }

# Coming from a staging (test) certificate? Replace it even though it's still valid.
RENEW="--keep-until-expiring"
if [ -z "$STAGING" ] && grep -q '^LETSENCRYPT_STAGING=true' .env; then RENEW="--force-renewal"; fi

env_has JWT_SECRET  || env_set JWT_SECRET  "$(secret)"
env_has ADMIN_TOKEN || env_set ADMIN_TOKEN "$(secret)"
env_set COMPOSE_PATH_SEPARATOR ":"
env_set COMPOSE_FILE "docker-compose.yml:docker-compose.letsencrypt.yml"
env_set LETSENCRYPT_DOMAIN "$DOMAIN"
env_set LETSENCRYPT_STAGING "$([ -n "$STAGING" ] && echo true || echo false)"
chmod 600 .env
echo "✓ .env ready (secrets kept private; Docker Compose now uses the Let's Encrypt setup)"

# ---- 2. certificate ----
docker compose stop certbot >/dev/null 2>&1 || true   # frees port 80 if a renewer is running
echo "→ Requesting a certificate for $DOMAIN${STAGING:+ (STAGING: test certificate, not trusted by browsers)}…"
docker compose run --rm --service-ports --entrypoint certbot certbot \
  certonly --standalone --non-interactive --agree-tos --no-eff-email \
  --email "$EMAIL" -d "$DOMAIN" --cert-name "$DOMAIN" \
  "$RENEW" $STAGING \
  --deploy-hook "sh /hooks/deploy.sh"

# Copy it into place even if certbot kept an existing, still-valid certificate.
docker compose run --rm --entrypoint sh -e RENEWED_LINEAGE="/etc/letsencrypt/live/$DOMAIN" \
  certbot /hooks/deploy.sh
echo "✓ Certificate installed"

# ---- 3. start ----
docker compose up -d --build
echo
echo "✓ Done. https://$DOMAIN is served with the Let's Encrypt certificate."
echo "  Renewal is automatic while the stack is running (check: docker compose logs certbot)."
echo "  Test:  curl https://$DOMAIN/healthz"
echo "  Admin dashboard (from your computer): ssh -L 9090:localhost:9090 <you>@<this-server>"
echo "                                         then open http://localhost:9090/admin"
echo "  Your ADMIN_TOKEN is in .env here."
