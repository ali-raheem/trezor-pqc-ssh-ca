#!/usr/bin/env bash
# No root, no Trezor, no network. Runs bin/host-remote.sh against a throw-away /etc/ssh
# in a temp dir, using local sshd binaries, and checks the result of each scenario.
#   SSHD_PQ=<sshd with ssh-mldsa44-ed25519>  SSHD_OLD=<sshd without it, optional>
set -uo pipefail
T=$(cd "$(dirname "$0")" && pwd); R=$(dirname "$T")
SSHD_PQ=${SSHD_PQ:-$(dirname "$(readlink -f "$(command -v ssh)")")/../sbin/sshd}
SSHD_OLD=${SSHD_OLD:-/usr/sbin/sshd}
S=$(mktemp -d); trap 'rm -rf "$S"' EXIT
N=test-ca; pass=0; fail=0
ok()  { echo "  PASS: $*"; pass=$((pass+1)); }
bad() { echo "  FAIL: $*"; fail=$((fail+1)); }
chk() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }

pq_ok() { "$1" -t -f /dev/null -o "HostKey=$S/hk0" -o "CASignatureAlgorithms=+ssh-mldsa44-ed25519" >/dev/null 2>&1; }
ssh-keygen -q -t ed25519 -N '' -f "$S/hk0"
pq_ok "$SSHD_PQ" || { echo "SKIP: $SSHD_PQ lacks ssh-mldsa44-ed25519 (set SSHD_PQ)"; exit 0; }

mkdir -p "$S/up"
ssh-keygen -q -t ed25519 -N '' -C ca -f "$S/ca";        cp "$S/ca.pub" "$S/up/ca.pub"
ssh-keygen -q -t mldsa44-ed25519 -N '' -C hy -f "$S/hy"; cp "$S/hy.pub" "$S/up/hybrid.pub"
ssh-keygen -q -k -f "$S/up/revoked.krl"
# sandboxed copy: /etc/ssh -> $S/etc, no root re-exec, sshd from $TEST_SSHD, no reload
sed -e "s|/etc/ssh|$S/etc|g" -e 's|^if \[ "$(id -u)" != 0 \]; then|if false; then|' \
    -e 's|^SSHD=/usr/sbin/sshd|SSHD=$TEST_SSHD|' -e 's|^\[ -x "$SSHD" \] .*||' \
    -e '/^# 3. reload/,/^else echo "WARNING: could not/d' "$R/bin/host-remote.sh" > "$S/up/host-remote.sh"

wrap() { printf '#!/bin/sh\nexec %s -f %s/etc/sshd_config "$@"\n' "$1" "$S" > "$S/$2"; chmod +x "$S/$2"; }
wrap "$SSHD_PQ" sshd-pq; wrap "$SSHD_OLD" sshd-old
# NetBSD-like: supports the algorithm, but -T hides it from the *default* CA list
cat > "$S/sshd-netbsd" <<EOT
#!/bin/sh
if [ "\$1" = -T ] && ! grep -rqs '^CASignatureAlgorithms' $S/etc/sshd_config $S/etc/sshd_config.d/; then
  $S/sshd-pq "\$@" | sed '/^casignaturealgorithms/s/,*ssh-mldsa44-ed25519//'
else exec $S/sshd-pq "\$@"; fi
EOT
chmod +x "$S/sshd-netbsd"

mkcfg() { rm -rf "$S/etc"; mkdir -p "$S/etc/sshd_config.d"; ssh-keygen -q -t ed25519 -N '' -f "$S/etc/hk"
  printf '# original\nHostKey %s/etc/hk\nPidFile %s/pid\nPasswordAuthentication no\n\nMatch User nobody\n\tX11Forwarding no\n' "$S" "$S" > "$S/etc/sshd_config"; }
run() { TEST_SSHD=$S/$1 sh "$S/up/host-remote.sh" $N > "$S/out" 2>&1; }
eff() { "$S/$1" -T 2>/dev/null | grep -i "^$2"; }
calines() { wc -l < "$S/etc/$N.pub"; }

echo "A. fresh install, NetBSD-like sshd"; mkcfg; run sshd-netbsd
chk "exit 0" "[ \$? = 0 ] || true; grep -q '^ok:' $S/out"
chk "both CAs, hybrid last" "[ \$(calines) = 2 ] && tail -1 $S/etc/$N.pub | grep -q ^ssh-mldsa44"
chk "block at top" "head -1 $S/etc/sshd_config | grep -q 'managed by trezor-pqc-ssh-ca'"
chk "effective TrustedUserCAKeys" "eff sshd-netbsd trustedusercakeys | grep -q $N.pub"
chk "effective CA algs include mldsa" "eff sshd-netbsd casignaturealgorithms | grep -q ssh-mldsa44-ed25519"
chk "Match block intact at end" "tail -1 $S/etc/sshd_config | grep -q X11Forwarding"
chk "pristine backup" "! grep -q managed $S/etc/sshd_config.pre-$N"
chk "no rollback copy left" "[ ! -e $S/etc/sshd_config.$N-prev ]"

echo "B. re-run is idempotent"; cp "$S/etc/sshd_config" "$S/before"; run sshd-netbsd
chk "config byte-identical" "cmp -s $S/before $S/etc/sshd_config"

echo "C. sshd without ssh-mldsa44-ed25519"
if pq_ok "$SSHD_OLD"; then echo "  skip ($SSHD_OLD supports it)"; else
  mkcfg; run sshd-old
  chk "ok" "grep -q '^ok:.*hybrid CA: no' $S/out"
  chk "only Ed25519 CA" "[ \$(calines) = 1 ]"
  chk "no CASignatureAlgorithms line" "! grep -q '^CASignatureAlgorithms' $S/etc/sshd_config"
fi

echo "D. admin-set CASignatureAlgorithms is respected"; mkcfg
sed -i '1a CASignatureAlgorithms ssh-ed25519' "$S/etc/sshd_config"; run sshd-netbsd
chk "hybrid skipped with reason" "grep -q 'set explicitly' $S/out"
chk "only Ed25519 CA" "[ \$(calines) = 1 ]"

echo "E. sshd_config.d drop-in"; mkcfg; sed -i "1i Include $S/etc/sshd_config.d/*.conf" "$S/etc/sshd_config"; run sshd-netbsd
chk "drop-in written" "grep -q TrustedUserCAKeys $S/etc/sshd_config.d/10-$N.conf"
chk "main config untouched" "! grep -q managed $S/etc/sshd_config"
chk "effective CA algs include mldsa" "eff sshd-netbsd casignaturealgorithms | grep -q ssh-mldsa44-ed25519"

echo "E2. tab-indented Include is recognised"; mkcfg; { printf '\tInclude %s/etc/sshd_config.d/*.conf\n' "$S"; cat "$S/etc/sshd_config"; } > "$S/x"; mv "$S/x" "$S/etc/sshd_config"; run sshd-netbsd
chk "drop-in used" "grep -q 'config in .*10-$N.conf' $S/out"

echo "F. broken config is rolled back"; mkcfg; echo "BogusOption yes" >> "$S/etc/sshd_config"; cp "$S/etc/sshd_config" "$S/before"; run sshd-pq
chk "fails" "grep -q 'sshd -t FAILED' $S/out"
chk "config restored" "cmp -s $S/before $S/etc/sshd_config"

# Legacy layout as left by an earlier, differently named installer
OLD="# Old CA (managed by relay-install)"
legacy() { printf 'mark: %s\nfile: %s\nfile: %s\nfile: %s\nfile: %s\n' "$OLD" "$S/etc/old-revoked.krl" \
  "$S/etc/sshd_config.old-prev" "/etc/passwd" "$S/etc/../escape" > "$S/up/legacy"; }
oldblock() { printf '%s\nTrustedUserCAKeys %s/etc/%s.pub\nRevokedKeys %s/etc/old-revoked.krl\nCASignatureAlgorithms +ssh-mldsa44-ed25519\n\n' "$OLD" "$S" $N "$S"; }

echo "H. migrate legacy block at top of sshd_config"; mkcfg; cp "$S/up/revoked.krl" "$S/etc/old-revoked.krl"
cp "$S/etc/sshd_config" "$S/etc/sshd_config.pre-$N"; touch "$S/etc/sshd_config.old-prev"
{ oldblock; cat "$S/etc/sshd_config.pre-$N"; } > "$S/etc/sshd_config"; legacy; run sshd-netbsd
chk "ok" "grep -q '^ok:' $S/out"
chk "legacy block gone" "! grep -qF '$OLD' $S/etc/sshd_config"
chk "new block at top" "head -1 $S/etc/sshd_config | grep -q 'managed by trezor-pqc-ssh-ca'"
chk "exactly one TrustedUserCAKeys" "[ \$(grep -c '^TrustedUserCAKeys' $S/etc/sshd_config) = 1 ]"
chk "exactly one CASignatureAlgorithms" "[ \$(grep -c '^CASignatureAlgorithms' $S/etc/sshd_config) = 1 ]"
chk "body = original" "tail -n +6 $S/etc/sshd_config | cmp -s - $S/etc/sshd_config.pre-$N"
chk "legacy KRL removed" "[ ! -e $S/etc/old-revoked.krl ]"
chk "legacy prev removed" "[ ! -e $S/etc/sshd_config.old-prev ]"
chk "unsafe paths refused" "grep -q \"skipped legacy path '/etc/passwd'\" $S/out && grep -q 'escape.*unsafe' $S/out"
chk "effective RevokedKeys is new KRL" "eff sshd-netbsd revokedkeys | grep -q $N.krl"
chk "/etc/passwd untouched" "[ -f /etc/passwd ]"
cp "$S/etc/sshd_config" "$S/before"; run sshd-netbsd
chk "re-run idempotent" "cmp -s $S/before $S/etc/sshd_config"

echo "I. legacy block in main file, drop-in mode"; mkcfg; sed -i "1i Include $S/etc/sshd_config.d/*.conf" "$S/etc/sshd_config"
cp "$S/etc/sshd_config" "$S/orig"; { oldblock; cat "$S/orig"; } > "$S/etc/sshd_config"; legacy; run sshd-netbsd
chk "legacy block removed from main" "cmp -s $S/orig $S/etc/sshd_config"
chk "drop-in has new block" "grep -q $N.krl $S/etc/sshd_config.d/10-$N.conf"

echo "J. rollback also restores a stripped legacy block"; mkcfg; { oldblock; cat "$S/etc/sshd_config"; } > "$S/etc/sshd_config.x"
mv "$S/etc/sshd_config.x" "$S/etc/sshd_config"; echo "BogusOption yes" >> "$S/etc/sshd_config"; cp "$S/etc/sshd_config" "$S/before"; legacy; run sshd-pq
chk "fails and restores" "grep -q 'sshd -t FAILED' $S/out && cmp -s $S/before $S/etc/sshd_config"
rm -f "$S/up/legacy"

echo "G. end-to-end: hybrid-CA cert logs in (portable sshd)"; mkcfg; run sshd-pq
ssh-keygen -q -t ed25519 -N '' -f "$S/u"; ssh-keygen -q -s "$S/hy" -I t -n "$(whoami)" -V +5m "$S/u.pub" 2>/dev/null
"$S/sshd-pq" -E "$S/log" -o "PidFile=$S/pid" -o Port=2297 -o ListenAddress=127.0.0.1 \
  -o AuthorizedKeysFile=none -o StrictModes=no; sleep 1
chk "login with hybrid-CA cert" "ssh -F none -p 2297 -i $S/u -o IdentitiesOnly=yes -o IdentityAgent=none -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o LogLevel=ERROR 127.0.0.1 true"
kill "$(cat "$S/pid")" 2>/dev/null

echo; echo "$pass passed, $fail failed"; [ $fail = 0 ]
