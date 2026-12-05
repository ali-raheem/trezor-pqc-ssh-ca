# Sourced by bin/*. Loads ca.conf and locates tools.
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
CONF=${CA_CONF:-$HERE/ca.conf}
[ -f "$CONF" ] || { echo "missing $CONF - copy ca.conf.example to ca.conf and edit it" >&2; exit 1; }
declare -A ROOT_VIA_HOST=()
# shellcheck disable=SC1090
. "$CONF"
ROOT_VIA=${ROOT_VIA:-auto}
: "${ED25519_IDENTITY:?} ${HYBRID_LABEL:?} ${HYBRID_HKDF_PREFIX:?} ${CA_NAME:?}"
HYBRID_PATH=${HYBRID_PATH:-"m/10016'/0'"}
DEFAULT_PRINCIPALS=${DEFAULT_PRINCIPALS:-$USER}
DEFAULT_VALIDITY=${DEFAULT_VALIDITY:-+52w}

# Instance data lives next to ca.conf (so a private repo can hold it, with this repo as a submodule)
INSTANCE=$(cd "$(dirname "$CONF")" && pwd)
CA_DIR=${CA_DIR:-$INSTANCE/ca}
HOSTS_FILE=${HOSTS_FILE:-$INSTANCE/hosts.txt}
ED_PUB=$CA_DIR/ed25519-ca.pub
HY_PUB=$CA_DIR/hybrid-ca.pub
KRL=$CA_DIR/revoked.krl
SERIAL_FILE=$CA_DIR/serial
LOG=$CA_DIR/issued.log

# Python that has trezorlib + PyNaCl: the interpreter trezor-agent runs with (uv/pipx/pip).
trezor_python() {
  local ta; ta=$(readlink -f "$(command -v trezor-agent)") || { echo "trezor-agent not found" >&2; return 1; }
  local py; py=$(head -1 "$ta" | sed -n 's/^#! *//p' | awk '{print $1}')
  [ -x "$py" ] || py=$(dirname "$ta")/python
  echo "$py"
}

# Prints "type base64" of the Ed25519 CA, or nothing if the device is missing/locked (never fails,
# so callers under `set -e -o pipefail` get to print a useful message).
ed_derive() { { trezor-agent -e ed25519 "$ED25519_IDENTITY" 2>/dev/null || true; } | awk '{print $1, $2}'; }
hybrid() {
  "$(trezor_python)" "$HERE/lib/trezor_hybrid_ca.py" --label "$HYBRID_LABEL" \
    --hkdf-prefix "$HYBRID_HKDF_PREFIX" --path "$HYBRID_PATH" --comment "$CA_NAME-hybrid" "$@"
}
