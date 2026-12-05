"""Seed-recoverable ML-DSA-44 + Ed25519 (ssh-mldsa44-ed25519) SSH CA, derived from a Trezor.

Derivation (every parameter is part of the key; change one and you get a different CA):

  out  = Trezor CipherKeyValue(path=PATH, key=LABEL, value=64*0x00, encrypt=True,
                               ask_on_encrypt=True, ask_on_decrypt=True, iv=none)    # SLIP-0011
  xi   = HKDF-SHA256(ikm=out, salt="", info=PREFIX + "/mldsa44-xi",    L=32)          # RFC 5869
  edsd = HKDF-SHA256(ikm=out, salt="", info=PREFIX + "/ed25519-seed", L=32)
  ML-DSA-44 keypair = FIPS 204 ML-DSA.KeyGen_internal(xi);  Ed25519 keypair = RFC 8032 from edsd
  OpenSSH ssh-mldsa44-ed25519: public = mldsa_pk(1312) || ed_pk(32), private = xi || edsd

CipherKeyValue keys are HMAC-derived from a hardened BIP32 node that is never published, so the
derivation does not depend on any elliptic-curve public key staying secret.

Needs trezorlib and PyNaCl (both come with trezor-agent) and OpenSSL >= 3.5 on PATH.
The derived private key is only ever held in memory and in a temporary ssh-agent.
"""
import argparse
import base64
import hashlib
import hmac
import os
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time

from nacl.signing import SigningKey

DEFAULT_PATH = "m/10016'/0'"
VALUE = bytes(64)
KEYTYPE = b"ssh-mldsa44-ed25519"


def parse_path(p: str):
    parts = p.strip().split("/")
    assert parts[0] == "m", "path must start with m/"
    out = []
    for c in parts[1:]:
        hard = c.endswith("'") or c.endswith("h")
        n = int(c.rstrip("'h"))
        out.append(n | 0x80000000 if hard else n)
    return out


# ---------------------------------------------------------------- derivation
def trezor_secret(path, label) -> bytes:
    """64 deterministic bytes from the Trezor seed (the device asks for confirmation)."""
    from trezorlib.client import PassphraseSetting, get_default_client
    from trezorlib.misc import encrypt_keyvalue

    client = get_default_client(app_name="trezor-pqc-ssh-ca")
    if not client.features.unlocked:
        client.ensure_unlocked()
    if client.features.passphrase_protection and os.environ.get("TREZOR_CA_PASSPHRASE_WALLET") != "1":
        session = client.get_session(passphrase="")       # standard wallet, same as trezor-agent's default
    else:
        session = client.get_session(passphrase=PassphraseSetting.AUTO)
    out = encrypt_keyvalue(session, path, label, VALUE, ask_on_encrypt=True, ask_on_decrypt=True)
    assert len(out) == 64
    return bytes(out)


def hkdf(ikm: bytes, info: bytes, length: int = 32) -> bytes:
    prk = hmac.new(b"\0" * 32, ikm, hashlib.sha256).digest()    # empty salt = HashLen zeros
    okm, t = b"", b""
    for i in range((length + 31) // 32):
        t = hmac.new(prk, t + info + bytes([i + 1]), hashlib.sha256).digest()
        okm += t
    return okm[:length]


def seeds_from_secret(secret: bytes, prefix: str):
    return (hkdf(secret, (prefix + "/mldsa44-xi").encode()),
            hkdf(secret, (prefix + "/ed25519-seed").encode()))


# ---------------------------------------------------------------- key material
# PKCS#8 for ML-DSA-44 in seed-only form: SEQ{ INT 0, AlgId{id-ml-dsa-44}, OCTET STRING{ [0] seed } }
_MLDSA44_PKCS8_SEED_PREFIX = bytes.fromhex("3034020100300b0609608648016503040311" "04228020")


def mldsa44_pub(xi: bytes) -> bytes:
    """FIPS 204 public key for seed xi via OpenSSL (seed on stdin, never in argv)."""
    spki = subprocess.run(["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
                          input=_MLDSA44_PKCS8_SEED_PREFIX + xi, capture_output=True, check=True).stdout
    assert len(spki) > 1312
    return spki[-1312:]


def ed25519_pub(seed: bytes) -> bytes:
    return bytes(SigningKey(seed).verify_key)


def _s(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def public_line(xi, edsd, comment: str) -> str:
    blob = _s(KEYTYPE) + _s(mldsa44_pub(xi) + ed25519_pub(edsd))
    return f"{KEYTYPE.decode()} {base64.b64encode(blob).decode()} {comment}"


def private_file(xi, edsd, comment: bytes, checkint=None) -> bytes:
    """Unencrypted openssh-key-v1 private key, laid out exactly as ssh-keygen writes it."""
    pk = mldsa44_pub(xi) + ed25519_pub(edsd)
    ci = checkint if checkint is not None else os.urandom(4)
    priv = ci + ci + _s(KEYTYPE) + _s(pk) + _s(xi + edsd) + _s(comment)
    priv += bytes(range(1, 1 + (-len(priv)) % 8))
    body = (b"openssh-key-v1\0" + _s(b"none") + _s(b"none") + _s(b"") + struct.pack(">I", 1)
            + _s(_s(KEYTYPE) + _s(pk)) + _s(priv))
    b64 = base64.b64encode(body).decode()
    return ("-----BEGIN OPENSSH PRIVATE KEY-----\n" + "\n".join(b64[i:i + 70] for i in range(0, len(b64), 70))
            + "\n-----END OPENSSH PRIVATE KEY-----\n").encode()


# ---------------------------------------------------------------- CLI
def main(argv=None):
    ap = argparse.ArgumentParser(description="Trezor-derived ssh-mldsa44-ed25519 CA")
    ap.add_argument("--label", required=True, help='CipherKeyValue key, shown on the device, e.g. "My SSH CA hybrid v1"')
    ap.add_argument("--hkdf-prefix", required=True, help='HKDF info prefix, e.g. "my-ca/v1"')
    ap.add_argument("--path", default=DEFAULT_PATH, help=f"BIP32 path (default {DEFAULT_PATH})")
    ap.add_argument("--comment", default="ssh-ca-hybrid", help="key comment (does not affect the key)")
    ap.add_argument("--expect", help="CA public key file the derived key must match")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("pubkey", help="print the CA public key")
    ex = sub.add_parser("agent-exec", help="run a command with the CA key in a temporary ssh-agent")
    ex.add_argument("command", nargs=argparse.REMAINDER)
    a = ap.parse_args(argv)

    print(f'>>> Confirm "{a.label}" on the Trezor', file=sys.stderr)
    xi, edsd = seeds_from_secret(trezor_secret(parse_path(a.path), a.label), a.hkdf_prefix)
    line = public_line(xi, edsd, a.comment)
    if a.expect and os.path.exists(a.expect):
        if line.split()[:2] != open(a.expect).read().split()[:2]:
            raise SystemExit("Trezor derived a DIFFERENT hybrid CA key - wrong seed/passphrase/device/parameters?")
    if a.cmd == "pubkey":
        print(line)
        return 0

    cmd = a.command[1:] if a.command[:1] == ["--"] else a.command
    if not cmd:
        raise SystemExit("agent-exec: no command given")
    d = tempfile.mkdtemp(prefix="trezor-pqc-ca.")
    sock = os.path.join(d, "agent.sock")
    agent = subprocess.Popen(["ssh-agent", "-D", "-a", sock], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            if os.path.exists(sock):
                break
            time.sleep(0.05)
        env = dict(os.environ, SSH_AUTH_SOCK=sock)
        subprocess.run(["ssh-add", "-q", "-"], input=private_file(xi, edsd, a.comment.encode()), env=env, check=True)
        del xi, edsd
        return subprocess.run(cmd, env=env).returncode
    finally:
        agent.send_signal(signal.SIGTERM)
        agent.wait()
        shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
