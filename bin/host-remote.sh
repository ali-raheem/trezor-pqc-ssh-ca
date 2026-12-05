#!/bin/sh
# Runs ON A HOST (uploaded by bin/host-install with ca.pub, hybrid.pub, revoked.krl).
#   sh host-remote.sh <CA_NAME> [su|sudo|doas|auto]    (how to become root; auto = sudo, doas, su)
# POSIX sh only: tested on Linux, NetBSD, FreeBSD, OpenBSD, illumos, GNU/Hurd.
#
# Installs:
#   /etc/ssh/<CA_NAME>.pub   Ed25519 CA, + hybrid CA appended LAST if this sshd supports
#                            ssh-mldsa44-ed25519 (OpenSSH 10.2 was seen to stop matching a
#                            TrustedUserCAKeys file at an unknown key type); adds
#                            "CASignatureAlgorithms +ssh-mldsa44-ed25519" where the build
#                            supports it but leaves it out of the default list (NetBSD)
#   /etc/ssh/<CA_NAME>.krl   revocation list
#   TrustedUserCAKeys/RevokedKeys/CASignatureAlgorithms as a managed block: an
#     sshd_config.d drop-in if that is included, else at the TOP of sshd_config
#     (appending could land inside a Match block); rewritten on every run.
# Optional ./legacy (from LEGACY_MARKERS / LEGACY_FILES in ca.conf) describes an older
# install: lines "mark: <marker line>" are stripped from sshd_config like our own block,
# lines "file: /etc/ssh/..." are deleted once the new config has passed sshd -t.
# Validates with sshd -t (rolls back on failure), then reloads sshd.
# ADDITIVE ONLY: authorized_keys keep working.
set -eu
DIR=$(cd "$(dirname "$0")" && pwd)
NAME=${1:?usage: host-remote.sh CA_NAME [su|sudo|doas|auto]}
VIA=${2:-auto}
case "$NAME" in *[!A-Za-z0-9._-]*) echo "bad CA_NAME" >&2; exit 1;; esac

if [ "$(id -u)" != 0 ]; then
  me="$DIR/host-remote.sh"
  case "$VIA" in
    su)   echo "(root password for su)"; exec su root -c "sh '$me' '$NAME' root" ;;
    sudo) exec sudo sh "$me" "$NAME" root ;;
    doas) exec doas sh "$me" "$NAME" root ;;
    *) if command -v sudo >/dev/null 2>&1; then exec sudo sh "$me" "$NAME" root
       elif command -v doas >/dev/null 2>&1; then exec doas sh "$me" "$NAME" root
       else echo "(root password for su)"; exec su root -c "sh '$me' '$NAME' root"; fi ;;
  esac
fi

CFG=/etc/ssh/sshd_config
SSHD=/usr/sbin/sshd
[ -x "$SSHD" ] || SSHD=$(command -v sshd)
MARK="# $NAME SSH CA (managed by trezor-pqc-ssh-ca)"

AWK=$(command -v nawk || command -v awk)   # illumos /usr/bin/awk is too old
ALG=ssh-mldsa44-ed25519
DROPIN=/etc/ssh/sshd_config.d/10-$NAME.conf
CAFILE=/etc/ssh/$NAME.pub
KRLFILE=/etc/ssh/$NAME.krl

# Markers of blocks we own: ours + any legacy ones
MARKS=$(mktemp); trap 'rm -f "$MARKS"' EXIT
{ echo "$MARK"; [ -f "$DIR/legacy" ] && sed -n 's/^mark: //p' "$DIR/legacy"; true; } > "$MARKS"

# Print a config file without managed blocks (marker + its directives + one blank line)
strip_block() {
  "$AWK" '
    FNR == NR { m[$0] = 1; next }
    ($0 in m) { skip = 1; next }
    skip && /^(TrustedUserCAKeys|RevokedKeys|CASignatureAlgorithms)[ \t]/ { next }
    skip && /^[ \t]*$/ { skip = 0; next }
    { skip = 0; print }' "$MARKS" "$1"
}

# 1. Hybrid CA support. Test the algorithm name itself (sshd rejects unknown
#    names), since some builds (e.g. NetBSD) support it but leave it out of the
#    default CASignatureAlgorithms list - then we add it with "+".
CASIG=""
if "$SSHD" -t -o "CASignatureAlgorithms=+$ALG" >/dev/null 2>&1; then
  if { strip_block "$CFG"; ls /etc/ssh/sshd_config.d/*.conf 2>/dev/null | grep -v "^$DROPIN\$" | xargs cat 2>/dev/null; } \
       | grep -qiE '^[[:space:]]*CASignatureAlgorithms'; then
    if "$SSHD" -T 2>/dev/null | grep -i '^casignaturealgorithms' | grep -q "$ALG"; then
      HY="hybrid CA: yes"
    else
      HY="hybrid CA: no - CASignatureAlgorithms is set explicitly in your config without $ALG; left alone"
    fi
  else
    CASIG="CASignatureAlgorithms +$ALG"
    HY="hybrid CA: yes"
  fi
else
  HY="hybrid CA: no (this sshd does not support $ALG)"
fi
case "$HY" in "hybrid CA: yes"*) HYBRID=1 ;; *) HYBRID=0 ;; esac

# 2. CA file (Ed25519 CA first, hybrid LAST: older sshd stop matching at an
#    unknown key line) and revocation list
cp "$DIR/ca.pub" $CAFILE.new
[ $HYBRID = 1 ] && cat "$DIR/hybrid.pub" >> $CAFILE.new
cp "$DIR/revoked.krl" $KRLFILE.new
chmod 644 $CAFILE.new $KRLFILE.new
mv $CAFILE.new $CAFILE
mv $KRLFILE.new $KRLFILE

# 3. sshd config: managed block is (re)written on every run
CONF="$MARK
TrustedUserCAKeys $CAFILE
RevokedKeys $KRLFILE"
[ -n "$CASIG" ] && CONF="$CONF
$CASIG"
[ -n "$CASIG" ] && HY="$HY (added '$CASIG')"

cp -p "$CFG" "$CFG.$NAME-prev"                 # state before this run, for rollback
[ -f "$DROPIN" ] && cp -p "$DROPIN" "$DROPIN.prev"
if grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config.d/\*\.conf' "$CFG"; then
  MODE=dropin
  printf '%s\n' "$CONF" > "$DROPIN"; chmod 644 "$DROPIN"
  strip_block "$CFG" > "$CFG.new"               # drop any (legacy) block from the main file
  if cmp -s "$CFG" "$CFG.new"; then rm -f "$CFG.new"; else
    [ -f "$CFG.pre-$NAME" ] || cp -p "$CFG" "$CFG.pre-$NAME"
    chmod 644 "$CFG.new"; mv "$CFG.new" "$CFG"
  fi
  where=$DROPIN
else
  MODE=top
  [ -f "$CFG.pre-$NAME" ] || cp -p "$CFG" "$CFG.pre-$NAME"   # pristine original, kept forever
  { printf '%s\n\n' "$CONF"; strip_block "$CFG.$NAME-prev"; } > "$CFG.new"
  chmod 644 "$CFG.new"; mv "$CFG.new" "$CFG"
  where="top of $CFG (original: $CFG.pre-$NAME)"
fi

if ! "$SSHD" -t; then
  echo "!!! sshd -t FAILED - rolling back config"
  cp -p "$CFG.$NAME-prev" "$CFG"
  if [ -f "$DROPIN.prev" ]; then cp -p "$DROPIN.prev" "$DROPIN"; elif [ $MODE = dropin ]; then rm -f "$DROPIN"; fi
  rm -f "$DROPIN.prev"
  exit 1
fi
rm -f "$DROPIN.prev" "$CFG.$NAME-prev"         # rollback copies; the pristine original stays in .pre-$NAME

# Legacy files: only plain paths under /etc/ssh/, never what we just installed
if [ -f "$DIR/legacy" ]; then
  sed -n 's/^file: //p' "$DIR/legacy" | while IFS= read -r f; do
    case "$f" in
      /etc/ssh/*..*|*[!A-Za-z0-9._/-]*) echo "skipped legacy path '$f' (unsafe)"; continue ;;
      /etc/ssh/?*) ;;
      *) echo "skipped legacy path '$f' (not under /etc/ssh/)"; continue ;;
    esac
    case "$f" in "$CFG"|"$CAFILE"|"$KRLFILE"|"$DROPIN"|"$CFG.pre-$NAME") echo "skipped legacy path '$f' (in use)"; continue ;; esac
    if [ -e "$f" ]; then rm -f "$f"; echo "removed legacy $f"; fi
  done
fi
eff=$("$SSHD" -T 2>/dev/null | grep -i '^trustedusercakeys' || true)
case "$eff" in *"$CAFILE"*) ;; *) echo "WARNING: effective setting is '$eff' (something else wins)";; esac

# 3. reload
if command -v systemctl >/dev/null 2>&1 && systemctl is-active -q ssh 2>/dev/null; then systemctl reload ssh
elif command -v systemctl >/dev/null 2>&1 && systemctl is-active -q sshd 2>/dev/null; then systemctl reload sshd
elif command -v systemctl >/dev/null 2>&1 && systemctl is-active -q ssh.socket 2>/dev/null; then echo "(socket-activated: applies to next connection)"
elif command -v rcctl >/dev/null 2>&1; then rcctl reload sshd
elif command -v svcadm >/dev/null 2>&1; then svcadm refresh ssh
elif [ -x /etc/rc.d/sshd ]; then /etc/rc.d/sshd reload
elif command -v service >/dev/null 2>&1 && [ -x /etc/init.d/ssh ]; then service ssh reload
elif [ -f /var/run/sshd.pid ]; then kill -HUP "$(cat /var/run/sshd.pid)"
else echo "WARNING: could not work out how to reload sshd - reload it manually"; fi

echo "ok: $("$SSHD" -V 2>&1 | grep -o 'OpenSSH_[^ ,]*' | head -1); config in $where; $HY"
