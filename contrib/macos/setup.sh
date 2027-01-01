#!/bin/bash
# Keep the age identity where only the _secrets user can read it, so that
# decrypting needs sudo. The original identity file is copied, not removed.
#
# Every step is checked and done only if needed, so this is safe to run again,
# for example after editing the identity or after a failed run.
#
# age is used from where it is installed, so it keeps getting updates. That also
# means a program running as you could replace it to get at the identity.
#
# First time:  sudo ./setup.sh <identities-file> <age-binary>
# After that:  sudo ./setup.sh
set -euo pipefail

DIR=/var/db/pw-secrets
ACCOUNT=_secrets
SUDO_LOCAL=/etc/pam.d/sudo_local
export PATH=/usr/bin:/bin:/usr/sbin:/sbin

die() { echo "error: $*" >&2; exit 1; }
can_run_age() { sudo -u "$ACCOUNT" "$age" --version >/dev/null 2>&1; }

[ "$(uname)" = Darwin ] || die "this script is for macOS"
[ "$(id -u)" = 0 ] && [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ] || die "run with sudo from your own account"
[ $# = 0 ] || [ $# = 2 ] || die "usage: sudo $0 [<identities-file> <age-binary>]"
for f in identities secret-decrypt; do
  [ ! -L "$DIR/$f" ] && { [ ! -e "$DIR/$f" ] || [ -f "$DIR/$f" ]; } || die "$DIR/$f is not a regular file"
done

# Without arguments, use what an earlier run set up.
source=${1:-}
age=${2:-$(sed -n 's/^exec \(.*\) --decrypt -i .*/\1/p' "$DIR/secret-decrypt" 2>/dev/null || true)}
if [ -n "$source" ]; then
  [ -s "$source" ] || die "no such file, or it is empty: $source"
  if [ -s "$DIR/identities" ] && ! cmp -s "$source" "$DIR/identities"; then
    die "$DIR/identities has different content; edit it instead of replacing it"
  fi
elif [ ! -s "$DIR/identities" ]; then
  die "no identity is set up yet; usage: sudo $0 <identities-file> <age-binary>"
fi
[ -n "$age" ] || die "age is not set up yet; usage: sudo $0 <identities-file> <age-binary>"
[[ "$age" =~ ^/[A-Za-z0-9._/-]+$ ]] || die "age path must be absolute, without spaces: $age"
[ -f "$age" ] && [ -x "$age" ] || die "not a program: $age"
uid=$(id -u "$ACCOUNT" 2>/dev/null || true)
[ -z "$uid" ] || [ "$uid" -lt 500 ] || die "$ACCOUNT is a normal user account"

trap 'echo "Setup failed. Fix the problem and run it again, or use undo.sh." >&2' ERR

if [ -z "$uid" ]; then
  used=$(dscl . -list /Users UniqueID | awk '{print $2}')
  for i in $(seq 450 499); do
    if ! grep -qx "$i" <<<"$used"; then uid=$i; break; fi
  done
  [ -n "$uid" ] || { echo "error: no free user id between 450 and 499" >&2; false; }
  echo "Creating the $ACCOUNT user"
fi
# The staff group (20) lets it reach an age installed in your home folder.
dscl . -create "/Users/$ACCOUNT"
dscl . -create "/Users/$ACCOUNT" UniqueID "$uid"
dscl . -create "/Users/$ACCOUNT" PrimaryGroupID 20
dscl . -create "/Users/$ACCOUNT" RealName "pw secrets"
dscl . -create "/Users/$ACCOUNT" NFSHomeDirectory /var/empty
dscl . -create "/Users/$ACCOUNT" UserShell /usr/bin/false
dscl . -create "/Users/$ACCOUNT" Password '*'
dscl . -create "/Users/$ACCOUNT" IsHidden 1
can_run_age || { echo "error: $ACCOUNT can't run $age" >&2; false; }

mkdir -p "$DIR"
if [ ! -s "$DIR/identities" ]; then
  install -o "$ACCOUNT" -g wheel -m 0400 "$source" "$DIR/identities"
  echo "Copied the identity to $DIR/identities"
fi
cat > "$DIR/secret-decrypt" <<EOF
#!/bin/sh
# Encrypted data on stdin, plaintext on stdout.
[ \$# = 0 ] || { echo "usage: secret-decrypt < file.age" >&2; exit 64; }
exec $age --decrypt -i $DIR/identities
EOF
chown root:wheel "$DIR" "$DIR/secret-decrypt"
chmod 0755 "$DIR" "$DIR/secret-decrypt"
chown "$ACCOUNT:wheel" "$DIR/identities"
chmod 0400 "$DIR/identities"

# Touch ID for sudo.
if [ ! -e "$SUDO_LOCAL" ]; then
  echo "auth       sufficient     pam_tid.so" > "$SUDO_LOCAL"
  chmod 0444 "$SUDO_LOCAL"
  touch "$DIR/created-sudo-local"
  echo "Turned on Touch ID for sudo"
elif ! grep -Eq '^[[:space:]]*auth.*pam_tid\.so' "$SUDO_LOCAL"; then
  echo "note: $SUDO_LOCAL exists without Touch ID, so sudo will ask for your password"
fi

result=$(echo probe | sudo -u "$ACCOUNT" "$age" -e -i "$DIR/identities" | sudo -u "$ACCOUNT" "$DIR/secret-decrypt")
[ "$result" = probe ] || { echo "error: test decryption failed" >&2; false; }
if sudo -u "$SUDO_USER" test -r "$DIR/identities"; then
  echo "error: $SUDO_USER can still read the protected identity" >&2; false
fi
trap - ERR

sudo -V | grep -q 'timestamp record: tty' ||
  echo "WARNING: sudo doesn't look limited to one terminal; check timestamp_type in sudoers"
sudo -u "$SUDO_USER" sudo -k
if sudo -u "$SUDO_USER" sudo -n true 2>/dev/null; then
  echo "WARNING: sudo doesn't ask $SUDO_USER for approval (NOPASSWD), so the identity isn't protected"
fi

echo "Everything is set up. pw needs this in your shell config:"
echo
echo "  export PW_DECRYPT_CMD=\"sudo -u $ACCOUNT $DIR/secret-decrypt\""
if [ -n "$source" ]; then
  echo
  echo "$source is still readable by every program you run. Delete it only after"
  echo "pw works in a new terminal and you have an encrypted backup."
fi
