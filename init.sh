#!/bin/sh
set -eu
umask 077
set -C
secret=$(openssl rand -hex 32)
printf 'CUTIE_ACCESS_KEY=cutie\nCUTIE_SECRET_KEY=%s\n' "$secret" > .env
echo "Created .env. Keep this file private."
