#!/bin/sh
# Finder launcher for the local preview on macOS.
set -eu
cd "$(dirname "$0")"
echo 'Cutie Storage · local preview'
echo 'Access key: cutie'
echo 'To view the secret key in a second terminal: cat ~/.cutie-storage/local/admin.secret'
echo 'Press Ctrl+C here to stop the local server.'
exec ./cutie start
