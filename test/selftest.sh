#!/usr/bin/env bash
# No Trezor needed. Checks that lib/trezor_hybrid_ca.py builds byte-for-byte the same
# ssh-mldsa44-ed25519 key file that ssh-keygen builds from the same two seeds.
# ssh-keygen is made deterministic with the detrand.so LD_PRELOAD shim; OpenSSH 10.6p2
# draws: 48B, 48B, then ML-DSA xi @96, Ed25519 seed @128, checkint @160.
# Re-run after upgrading OpenSSH: a FAIL means the key format or RNG use changed.
set -euo pipefail
T=$(cd "$(dirname "$0")" && pwd); R=$(dirname "$T")
ssh -Q key | grep -qx ssh-mldsa44-ed25519 || { echo "SKIP: local OpenSSH lacks ssh-mldsa44-ed25519"; exit 0; }
PY=$(CA_CONF=$R/ca.conf.example bash -c ". '$R/lib/common.sh'; trezor_python")
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
gcc -O2 -shared -fPIC -o "$W/detrand.so" "$T/detrand.c"
SEED=$(head -c32 /dev/urandom | od -An -tx1 | tr -d ' \n')
DETRAND_SEED=$SEED LD_PRELOAD=$W/detrand.so ssh-keygen -q -t mldsa44-ed25519 -N '' -C test -f "$W/k"
SEED=$SEED PYTHONPATH=$R/lib "$PY" - "$W/k" <<'PY'
import os, struct, sys, trezor_hybrid_ca as h
def chacha20(key, n):          # RFC 8439 block function, counter 0, zero nonce (as detrand.c)
    M = 0xffffffff; R = lambda v, c: ((v << c) & M) | (v >> (32 - c))
    k = struct.unpack("<8I", key); out = b""; ctr = 0
    while len(out) < n:
        s = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574, *k, ctr, 0, 0, 0]; x = s[:]
        def q(a, b, c, d):
            x[a] = (x[a] + x[b]) & M; x[d] = R(x[d] ^ x[a], 16); x[c] = (x[c] + x[d]) & M; x[b] = R(x[b] ^ x[c], 12)
            x[a] = (x[a] + x[b]) & M; x[d] = R(x[d] ^ x[a], 8);  x[c] = (x[c] + x[d]) & M; x[b] = R(x[b] ^ x[c], 7)
        for _ in range(10):
            q(0, 4, 8, 12); q(1, 5, 9, 13); q(2, 6, 10, 14); q(3, 7, 11, 15)
            q(0, 5, 10, 15); q(1, 6, 11, 12); q(2, 7, 8, 13); q(3, 4, 9, 14)
        out += struct.pack("<16I", *[(x[i] + s[i]) & M for i in range(16)]); ctr += 1
    return out[:n]
st = chacha20(bytes.fromhex(os.environ["SEED"]), 192)
mine = h.private_file(st[96:128], st[128:160], b"test", checkint=st[160:164][::-1])
ok = mine == open(sys.argv[1], "rb").read()
print("PASS: serializer == ssh-keygen" if ok else "FAIL: serializer differs from ssh-keygen"); sys.exit(0 if ok else 1)
PY
