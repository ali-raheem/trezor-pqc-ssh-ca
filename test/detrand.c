/*
 * detrand.so: LD_PRELOAD shim that makes a program's randomness a deterministic
 * ChaCha20 keystream keyed by DETRAND_SEED (64 hex chars = 32 bytes).
 * Used ONLY to run ssh-keygen keygen reproducibly from a Trezor-derived secret.
 *
 *   DETRAND_SEED=<hex> [DETRAND_LOG=1] LD_PRELOAD=./detrand.so ssh-keygen ...
 *
 * Refuses to run (abort) if DETRAND_SEED is missing or malformed, so it can
 * never silently fall back to a weak/zero key.
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

static uint32_t key[8], ctr = 0;
static uint8_t blk[64];
static size_t pos = 64;
static int ready = 0, logon = 0;
static unsigned long long total = 0;

#define ROTL(a, b) (((a) << (b)) | ((a) >> (32 - (b))))
#define QR(a, b, c, d) (a += b, d ^= a, d = ROTL(d, 16), c += d, b ^= c, b = ROTL(b, 12), \
                        a += b, d ^= a, d = ROTL(d, 8), c += d, b ^= c, b = ROTL(b, 7))

static void chacha_block(void) {
    uint32_t s[16] = {0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
                      key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7],
                      ctr++, 0, 0, 0};
    uint32_t x[16];
    memcpy(x, s, sizeof x);
    for (int i = 0; i < 10; i++) {
        QR(x[0], x[4], x[8], x[12]); QR(x[1], x[5], x[9], x[13]);
        QR(x[2], x[6], x[10], x[14]); QR(x[3], x[7], x[11], x[15]);
        QR(x[0], x[5], x[10], x[15]); QR(x[1], x[6], x[11], x[12]);
        QR(x[2], x[7], x[8], x[13]); QR(x[3], x[4], x[9], x[14]);
    }
    for (int i = 0; i < 16; i++) {
        uint32_t v = x[i] + s[i];
        blk[4 * i] = v; blk[4 * i + 1] = v >> 8; blk[4 * i + 2] = v >> 16; blk[4 * i + 3] = v >> 24;
    }
    pos = 0;
}

static void init(void) {
    if (ready) return;
    const char *h = getenv("DETRAND_SEED");
    uint8_t k[32];
    if (!h || strlen(h) != 64) { fprintf(stderr, "detrand: DETRAND_SEED must be 64 hex chars\n"); abort(); }
    for (int i = 0; i < 32; i++)
        if (sscanf(h + 2 * i, "%2hhx", &k[i]) != 1) { fprintf(stderr, "detrand: bad hex\n"); abort(); }
    for (int i = 0; i < 8; i++)
        key[i] = k[4 * i] | k[4 * i + 1] << 8 | k[4 * i + 2] << 16 | (uint32_t)k[4 * i + 3] << 24;
    memset(k, 0, sizeof k);
    logon = getenv("DETRAND_LOG") != NULL;
    ready = 1;
}

static void fill(const char *who, void *buf, size_t n) {
    init();
    if (logon) fprintf(stderr, "detrand: %s(%zu) @%llu\n", who, n, total);
    total += n;
    uint8_t *p = buf;
    while (n--) { if (pos == 64) chacha_block(); *p++ = blk[pos++]; }
}

void arc4random_buf(void *buf, size_t n) { fill("arc4random_buf", buf, n); }
uint32_t arc4random(void) { uint32_t v; fill("arc4random", &v, 4); return v; }
uint32_t arc4random_uniform(uint32_t ub) {
    if (ub < 2) return 0;
    uint32_t min = -ub % ub, r;
    do r = arc4random(); while (r < min);
    return r % ub;
}
ssize_t getrandom(void *buf, size_t n, unsigned int flags) { (void)flags; fill("getrandom", buf, n); return n; }
int getentropy(void *buf, size_t n) { fill("getentropy", buf, n); return 0; }
int RAND_bytes(unsigned char *buf, int n) { fill("RAND_bytes", buf, n); return 1; }
int RAND_priv_bytes(unsigned char *buf, int n) { fill("RAND_priv_bytes", buf, n); return 1; }
