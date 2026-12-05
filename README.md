# trezor-pqc-ssh-ca

SSH user certificate authorities that live on a **Trezor** and can be **recovered from its seed alone**.
There are no CA key files, no stubs and nothing to back up except the seed. There are two CAs:

| | Ed25519 CA | Hybrid post-quantum CA |
|---|---|---|
| Algorithm | `ssh-ed25519` | `ssh-mldsa44-ed25519` (ML-DSA-44 + Ed25519 composite) |
| Derived via | [`trezor-agent`](https://github.com/romanz/trezor-agent), SLIP-0013 | Trezor `CipherKeyValue` (SLIP-0011) → HKDF → FIPS 204 / RFC 8032 |
| Private key | never leaves the Trezor | rebuilt in memory for one signature, held only in a temporary `ssh-agent` |
| Hosts | any OpenSSH | OpenSSH builds with `ssh-mldsa44-ed25519` (e.g. 10.6) |
| Subject keys it can sign | `ssh-ed25519`, `ecdsa-sha2-nistp256` | any |
| Quantum-safe signatures | no | yes, as long as ML-DSA-44 holds |

Every signature needs a confirmation on the device. The Ed25519 CA is the fallback that works everywhere.
The hybrid CA covers the day a quantum computer can forge Ed25519 signatures. Session confidentiality is a
separate matter: it comes from OpenSSH's own post-quantum key exchange (`mlkem768x25519-sha256`).

The ultimate goal is the "I lost everything but my seed" scenario. Restore the seed onto any Trezor,
generate a fresh key, sign it, and log in.

> Not audited. The hybrid CA's private key exists in your computer's memory while it signs. That is weaker
> isolation than the Ed25519 CA, whose key stays on the device. Read "Security notes" below.

## Requirements

- A Trezor with a seed you have backed up. Tested on the Trezor Safe 5.
- `trezor-agent`, for example `uv tool install trezor-agent` or `pipx install trezor-agent`. Its Python env
  provides `trezorlib` and `PyNaCl`.
- OpenSSH. For the hybrid CA you need a build with `ssh-mldsa44-ed25519` (`ssh -Q key | grep mldsa`).
- OpenSSL ≥ 3.5, which provides ML-DSA.
- For `test/selftest.sh`: gcc.

## Setup

```sh
cp ca.conf.example ca.conf   # pick your identity strings - see "What to back up"
$EDITOR ca.conf
bin/ca-init                  # derives both CA public keys into ca/ (confirm the label on the device)
```

`ca.conf`, `ca/` and `hosts.txt` are git-ignored: they describe *your* instance. `ca/` and `hosts.txt` are
looked for **next to `ca.conf`**. That lets you keep your instance in its own (private) repo and use this one
as a submodule:

```sh
git submodule add https://github.com/ali-raheem/trezor-pqc-ssh-ca tool   # https: clonable without SSH keys
CA_CONF=$PWD/ca.conf tool/bin/ca-sign ~/.ssh/id_ed25519.pub
```

The submodule pins an exact commit, so a later change to the tooling can't silently change how your keys
are derived.

## Signing

```sh
bin/ca-sign ~/.ssh/id_ed25519.pub              # Ed25519 CA, principals/validity from ca.conf
bin/ca-sign -H ~/.ssh/id_mldsa44_ed25519.pub   # hybrid CA
bin/ca-sign -n root -V +1h -I break-glass k.pub
bin/ca-verify [-H]                             # does this Trezor derive the CAs in ca/?
```

`ssh` picks up `<key>-cert.pub` automatically. Serials and an issue log are kept in `ca/`.

## Hosts

```sh
bin/host-install myhost           # any ~/.ssh/config alias
bin/host-install                  # every line of hosts.txt
```

The CA files and `bin/host-remote.sh` go over sftp, and `ssh -t host sh …` runs the script. That works with
any login shell (sh, ksh, csh, nushell). The script is POSIX `sh` and has been used on Linux, NetBSD, FreeBSD,
OpenBSD, illumos and GNU/Hurd. It becomes root as set by `ROOT_VIA` (su, sudo, doas, or auto), overridable per host with `ROOT_VIA_HOST`, and does the following:

- writes `/etc/ssh/<CA_NAME>.pub` with the Ed25519 CA first. The hybrid CA is appended **last**, and only if
  `sshd -t -o CASignatureAlgorithms=+ssh-mldsa44-ed25519` passes. OpenSSH 10.2 was seen to stop matching a
  `TrustedUserCAKeys` file at a key type it doesn't know.
- adds `CASignatureAlgorithms +ssh-mldsa44-ed25519`, because some builds (NetBSD's) support the algorithm but
  leave it out of the default CA list. If you set `CASignatureAlgorithms` yourself, it is left alone.
- writes a managed block with `TrustedUserCAKeys`, `RevokedKeys` and the above. It goes in an
  `sshd_config.d` drop-in if one is included; otherwise at the **top** of `sshd_config`, because appended
  lines could land in a `Match` block. The block is rewritten on every run, and the original is kept as
  `sshd_config.pre-<CA_NAME>`.
- runs `sshd -t` and rolls back on failure. Then it reloads sshd (systemd, rcctl, rc.d, svcadm, service or HUP)
  and checks that you can still log in.

To migrate from an older or differently named install, list its marker lines and files in `LEGACY_MARKERS`
and `LEGACY_FILES` in `ca.conf`. Those blocks are stripped, and the files (only under `/etc/ssh/`) are deleted
after the new config passes `sshd -t`.

It is **additive**: `authorized_keys` keep working. Without an `AuthorizedPrincipalsFile`, a cert works for a
login user only if that user is listed in its principals.

## What to back up

1. **The seed** (and passphrase, if you set `TREZOR_CA_PASSPHRASE_WALLET=1`; the default is the
   standard no-passphrase wallet).
2. **Your `ca.conf` values.** They are part of the key derivation, so a different string gives a different CA:
   - Ed25519: `trezor-agent -e ed25519 <ED25519_IDENTITY>`
   - Hybrid: `CipherKeyValue(path=HYBRID_PATH, key=HYBRID_LABEL, value=64×0x00, encrypt, ask_on_encrypt,
     ask_on_decrypt, no IV)` → `out`; then `xi = HKDF-SHA256(out, salt="", info=PREFIX+"/mldsa44-xi")` and
     `ed = HKDF-SHA256(out, salt="", info=PREFIX+"/ed25519-seed")`, 32 bytes each. The keys are
     ML-DSA-44 KeyGen(xi) and Ed25519(ed); the OpenSSH private key field is `xi || ed`.
3. Optional: the two CA fingerprints, to check a recovery. Neither these values nor the fingerprints are
   secret: without the seed they are useless.

## Recovery from the seed alone

```sh
uv tool install trezor-agent
git clone <this repo> && cd trezor-pqc-ssh-ca
cp ca.conf.example ca.conf && $EDITOR ca.conf     # your backed-up values
bin/ca-init                                       # compare fingerprints with your notes
ssh-keygen -t ed25519 -f ~/.ssh/id_rescue
bin/ca-sign -I rescue -V +1d ~/.ssh/id_rescue.pub
ssh -i ~/.ssh/id_rescue user@host
```

Without this repo, you can still use the Ed25519 CA with nothing but `trezor-agent` and OpenSSH:

```sh
trezor-agent -e ed25519 ssh://my-ssh-ca | awk '{print $1,$2}' > ca.pub
trezor-agent -e ed25519 ssh://my-ssh-ca -- ssh-keygen -U -s ca.pub -I rescue -n user -V +1d id_rescue.pub
```

## Revoking

```sh
ssh-keygen -k -u -f ca/revoked.krl -s ca/ed25519-ca.pub <(echo "serial: 7")   # by serial, per CA
ssh-keygen -k -u -f ca/revoked.krl lost_key.pub                               # by key
bin/host-install                                                              # push it
```

To replace a CA, change its identity string (for example `…v2`), run `bin/ca-init` with a fresh `ca/`, then
run `bin/host-install`.

## How the hybrid CA works

ssh-keygen has no "generate from seed" option. The code doesn't try to make ssh-keygen deterministic. Instead,
`lib/trezor_hybrid_ca.py` builds the key itself:

1. It derives 64 bytes from the Trezor with `CipherKeyValue`. That output is an HMAC/AES function of a hardened
   BIP32 node that is never published, so it doesn't rely on an elliptic-curve public key staying secret.
2. HKDF splits the output into the ML-DSA seed ξ and the Ed25519 seed.
3. It computes the ML-DSA-44 public key with OpenSSL, passing the seed on stdin. PyNaCl computes the Ed25519
   key.
4. It writes the `openssh-key-v1` file in the exact layout ssh-keygen uses, pipes it into a temporary
   `ssh-agent` (`ssh-add -`), and runs `ssh-keygen -s` against that agent.

`test/selftest.sh` checks step 4. It makes ssh-keygen deterministic with an `LD_PRELOAD` shim
(`test/detrand.c`, a ChaCha20 stream in place of `arc4random`/`getentropy`). It then confirms that the
serializer reproduces ssh-keygen's output **byte for byte** from the same two seeds. Re-run it after
upgrading OpenSSH.

## Tests

| Test | Needs | Checks |
|---|---|---|
| `test/selftest.sh` | gcc, OpenSSH with `ssh-mldsa44-ed25519` | the hybrid key serializer matches ssh-keygen byte for byte |
| `test/host-remote-sandbox.sh` | an sshd with `ssh-mldsa44-ed25519` (and optionally one without) | `host-remote.sh` against a throwaway `/etc/ssh`: fresh install, idempotent re-run, NetBSD-style defaults, an old sshd, admin overrides, drop-in, rollback, legacy migration, end-to-end cert login |

## Security notes

- **Ed25519 CA:** the private key never leaves the Trezor. It isn't quantum-safe. Because the CA public key
  sits on every host, a future quantum attacker could compute the private key and forge certs. Retire it
  once all hosts support the hybrid CA.
- **Hybrid CA:** forging a cert needs *both* ML-DSA-44 and Ed25519 broken. The private key is built on the
  host computer for each signature. Malware there at that moment could steal it, which is not true of the
  Ed25519 CA. Sign on a machine you trust.
- **Device confirmations:** the Trezor shows the identity (Ed25519) or the label (hybrid). It does **not** show
  the certificate contents. Check what you're signing before you confirm.
- **libagent limitation:** the Ed25519 CA can't sign `sk-*` (FIDO) subject keys, because libagent doesn't parse
  their certificate blobs. Use the hybrid CA for those.

## License

MIT, see [LICENSE](LICENSE).
