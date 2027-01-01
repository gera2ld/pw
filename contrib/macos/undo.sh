#!/bin/bash
# Revert setup.sh. The identity is copied to <restore-path> before the protected
# copy is removed, unless that file already has the same content.
#
# Usage: sudo ./undo.sh <restore-path>
set -euo pipefail

DIR=/var/db/pw-secrets
ACCOUNT=_secrets
SUDO_LOCAL=/etc/pam.d/sudo_local
export PATH=/usr/bin:/bin:/usr/sbin:/sbin

die() { echo "error: $*" >&2; exit 1; }

[ "$(id -u)" = 0 ] && [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ] || die "run with sudo from your own account"
[ $# = 1 ] || die "usage: sudo $0 <restore-path>"
[ -d "$DIR" ] || die "$DIR doesn't exist; nothing to undo"

if [ -s "$DIR/identities" ]; then
  if [ -e "$1" ]; then
    cmp -s "$DIR/identities" "$1" || die "$1 exists with different content; choose another path"
  else
    install -o "$SUDO_USER" -m 0600 "$DIR/identities" "$1"
    cmp -s "$DIR/identities" "$1" || die "could not restore the identity to $1"
  fi
  echo "Identity is at $1"
fi

if [ -e "$DIR/created-sudo-local" ]; then
  if [ "$(cat "$SUDO_LOCAL" 2>/dev/null)" = "auth       sufficient     pam_tid.so" ]; then
    rm -f "$SUDO_LOCAL"
  else
    echo "note: $SUDO_LOCAL was changed since setup, so it was left alone"
  fi
fi

if dscl . -read "/Users/$ACCOUNT" >/dev/null 2>&1; then dscl . -delete "/Users/$ACCOUNT"; fi
rm -rf /var/db/pw-secrets

echo "Done. Remove PW_DECRYPT_CMD from your shell config."
