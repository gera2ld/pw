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
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

die() { echo "error: $*" >&2; exit 1; }
can_run_age() { sudo -u "$ACCOUNT" "$age" --version >/dev/null 2>&1; }

[ "$(uname)" = Linux ] || die "this script is for Linux"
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
command -v useradd >/dev/null || die "useradd is missing"

trap 'echo "Setup failed. Fix the problem and run it again, or use undo.sh." >&2' ERR

if ! id "$ACCOUNT" >/dev/null 2>&1; then
  echo "Creating the $ACCOUNT user"
  useradd --system --no-create-home --home-dir /nonexistent --shell "$(command -v nologin || echo /bin/false)" "$ACCOUNT"
fi
# An age installed in your home folder may only be reachable through your group.
if ! can_run_age; then
  usermod -aG "$(id -gn "$SUDO_USER")" "$ACCOUNT"
  can_run_age || {
    echo "error: $ACCOUNT can't run $age" >&2
    echo "Let your group enter your home folder (chmod g+x ~), or install age system-wide." >&2
    false
  }
fi

mkdir -p "$DIR"
if [ ! -s "$DIR/identities" ]; then
  install -o "$ACCOUNT" -g root -m 0400 "$source" "$DIR/identities"
  echo "Copied the identity to $DIR/identities"
fi
cat > "$DIR/secret-decrypt" <<EOF
#!/bin/sh
# Encrypted data on stdin, plaintext on stdout.
[ \$# = 0 ] || { echo "usage: secret-decrypt < file.age" >&2; exit 64; }
exec $age --decrypt -i $DIR/identities
EOF
chown root:root "$DIR" "$DIR/secret-decrypt"
chmod 0755 "$DIR" "$DIR/secret-decrypt"
chown "$ACCOUNT:root" "$DIR/identities"
chmod 0400 "$DIR/identities"

result=$(echo probe | sudo -u "$ACCOUNT" "$age" -e -i "$DIR/identities" | sudo -u "$ACCOUNT" "$DIR/secret-decrypt")
[ "$result" = probe ] || { echo "error: test decryption failed" >&2; false; }
if sudo -u "$SUDO_USER" test -r "$DIR/identities"; then
  echo "error: $SUDO_USER can still read the protected identity" >&2; false
fi
trap - ERR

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
