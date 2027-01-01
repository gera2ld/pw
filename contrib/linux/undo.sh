#!/bin/bash
# Revert setup.sh. The identity is copied to <restore-path> before the protected
# copy is removed, unless that file already has the same content.
#
# Usage: sudo ./undo.sh <restore-path>
set -euo pipefail

DIR=/var/db/pw-secrets
ACCOUNT=_secrets
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

die() { echo "error: $*" >&2; exit 1; }

[ "$(id -u)" = 0 ] && [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ] || die "run with sudo from your own account"
[ $# = 1 ] || die "usage: sudo $0 <restore-path>"
[ -d "$DIR" ] || die "$DIR doesn't exist; nothing to undo"

if [ -s "$DIR/identities" ]; then
  if [ -e "$1" ]; then
    cmp -s "$DIR/identities" "$1" || die "$1 exists with different content; choose another path"
  else
    install -o "$SUDO_USER" -g "$(id -gn "$SUDO_USER")" -m 0600 "$DIR/identities" "$1"
    cmp -s "$DIR/identities" "$1" || die "could not restore the identity to $1"
  fi
  echo "Identity is at $1"
fi

if id "$ACCOUNT" >/dev/null 2>&1; then userdel "$ACCOUNT"; fi
rm -rf /var/db/pw-secrets

echo "Done. Remove PW_DECRYPT_CMD from your shell config."
