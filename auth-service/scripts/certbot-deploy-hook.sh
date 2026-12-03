#!/bin/sh
# Certbot "deploy hook": runs inside the certbot container after a certificate
# is issued or renewed. Copies it to the shared `certs` volume, readable by
# auth-service (which runs as the non-root user 65532). auth-service notices
# the new files within a minute and starts using them without a restart.
set -eu
: "${RENEWED_LINEAGE:?certbot sets this to /etc/letsencrypt/live/<domain>}"

umask 077
cp -L "$RENEWED_LINEAGE/fullchain.pem" /certs/tls.crt.new
cp -L "$RENEWED_LINEAGE/privkey.pem" /certs/tls.key.new
chown 65532:65532 /certs/tls.crt.new /certs/tls.key.new
chmod 644 /certs/tls.crt.new
chmod 600 /certs/tls.key.new
# Rename into place (atomic per file), key first so a fresh cert never
# appears next to the old key.
mv -f /certs/tls.key.new /certs/tls.key
mv -f /certs/tls.crt.new /certs/tls.crt
echo "Installed certificate from $RENEWED_LINEAGE for auth-service"
