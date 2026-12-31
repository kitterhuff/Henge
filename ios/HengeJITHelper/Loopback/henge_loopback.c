// SPDX-License-Identifier: GPL-2.0-or-later
// A WireGuard responder for one known peer, on loopback only. It decrypts each IPv4 packet for 10.7.0.1,
// swaps source and destination, encrypts it again and returns it. Swapping leaves both checksums valid.
// No cookies, no timers and no replay window: only processes on this device can reach the socket.
#include "henge_loopback.h"
#include "blake2.h"
#include "monocypher.h"
#include "henge_loopback_keys.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define PORT 51820
#define SESSIONS 4

typedef struct { bool used; uint32_t ours, theirs; uint8_t recv[32], send[32]; uint64_t counter; } session_t;

static session_t sessions[SESSIONS];
static unsigned next_session;
static int sock = -1;
static pthread_t thread;
static atomic_bool running;
static atomic_int reflected;

static void hash2(uint8_t out[32], const void *a, size_t an, const void *b, size_t bn) {
    blake2s_state s;
    blake2s_init(&s, 32);
    blake2s_update(&s, a, an);
    blake2s_update(&s, b, bn);
    blake2s_final(&s, out, 32);
}

static void hmac(uint8_t out[32], const uint8_t key[32], const void *in, size_t n) {
    uint8_t pad[64], inner[32];
    for (int i = 0; i < 64; i++) pad[i] = (i < 32 ? key[i] : 0) ^ 0x36;
    hash2(inner, pad, 64, in, n);
    for (int i = 0; i < 64; i++) pad[i] ^= 0x36 ^ 0x5c;
    hash2(out, pad, 64, inner, 32);
}

/// Noise's HKDF. `ck` becomes the first output; `second` and `third` are optional.
static void kdf(uint8_t ck[32], const void *in, size_t n, uint8_t *second, uint8_t *third) {
    uint8_t prk[32], t[33], next[32];
    hmac(prk, ck, in, n);
    t[0] = 1;
    hmac(ck, prk, t, 1);
    if (!second) return;
    memcpy(t, ck, 32); t[32] = 2;
    hmac(next, prk, t, 33);
    memcpy(second, next, 32);
    if (!third) return;
    memcpy(t, next, 32); t[32] = 3;
    hmac(third, prk, t, 33);
}

static void nonce_for(uint8_t nonce[12], uint64_t counter) {
    memset(nonce, 0, 12);
    for (int i = 0; i < 8; i++) nonce[4 + i] = (uint8_t)(counter >> (8 * i));
}

static void seal(uint8_t *out, const uint8_t key[32], uint64_t counter,
                 const uint8_t *ad, size_t adn, const uint8_t *plain, size_t n) {
    uint8_t nonce[12];
    nonce_for(nonce, counter);
    crypto_aead_ctx ctx;
    crypto_aead_init_ietf(&ctx, key, nonce);
    crypto_aead_write(&ctx, out, out + n, ad, adn, plain, n);
}

/// `n` counts the 16-byte tag.
static bool open_box(uint8_t *out, const uint8_t key[32], uint64_t counter,
                     const uint8_t *ad, size_t adn, const uint8_t *cipher, size_t n) {
    if (n < 16) return false;
    uint8_t nonce[12];
    nonce_for(nonce, counter);
    crypto_aead_ctx ctx;
    crypto_aead_init_ietf(&ctx, key, nonce);
    return crypto_aead_read(&ctx, out, cipher + n - 16, ad, adn, cipher, n - 16) == 0;
}

static uint32_t le32(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static void put32(uint8_t *p, uint32_t v) {
    for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i));
}

static void mac1(uint8_t out[16], const uint8_t public_key[32], const uint8_t *msg, size_t n) {
    uint8_t key[32];
    hash2(key, "mac1----", 8, public_key, 32);
    blake2s(out, 16, msg, n, key, 32);
}

/// Handshake initiation (148 bytes) in, response (92 bytes) out.
static bool handshake(const uint8_t *m, uint8_t r[92]) {
    static const char construction[] = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
    static const char identifier[] = "WireGuard v1 zx2c4 Jason@zx2c4.com";
    uint8_t pub[32], ck[32], h[32], k[32], dh[32], peer[32], stamp[12], tag[16];
    crypto_x25519_public_key(pub, HENGE_HELPER_PRIVATE);

    mac1(tag, pub, m, 116);
    if (memcmp(tag, m + 116, 16) != 0) return false;

    blake2s(ck, 32, construction, sizeof construction - 1, NULL, 0);
    hash2(h, ck, 32, identifier, sizeof identifier - 1);
    hash2(h, h, 32, pub, 32);

    const uint8_t *their_ephemeral = m + 8;
    kdf(ck, their_ephemeral, 32, NULL, NULL);
    hash2(h, h, 32, their_ephemeral, 32);
    crypto_x25519(dh, HENGE_HELPER_PRIVATE, their_ephemeral);
    kdf(ck, dh, 32, k, NULL);
    if (!open_box(peer, k, 0, h, 32, m + 40, 48)) return false;
    if (memcmp(peer, HENGE_PHONE_PUBLIC, 32) != 0) return false;
    hash2(h, h, 32, m + 40, 48);
    crypto_x25519(dh, HENGE_HELPER_PRIVATE, peer);
    kdf(ck, dh, 32, k, NULL);
    if (!open_box(stamp, k, 0, h, 32, m + 88, 28)) return false;
    hash2(h, h, 32, m + 88, 28);

    uint8_t secret[32], ephemeral[32], psk[32] = {0}, t[32];
    arc4random_buf(secret, 32);
    crypto_x25519_public_key(ephemeral, secret);

    memset(r, 0, 92);
    r[0] = 2;
    uint32_t ours;
    arc4random_buf(&ours, 4);
    put32(r + 4, ours);
    memcpy(r + 8, m + 4, 4);
    memcpy(r + 12, ephemeral, 32);
    kdf(ck, ephemeral, 32, NULL, NULL);
    hash2(h, h, 32, ephemeral, 32);
    crypto_x25519(dh, secret, their_ephemeral);
    kdf(ck, dh, 32, NULL, NULL);
    crypto_x25519(dh, secret, peer);
    kdf(ck, dh, 32, NULL, NULL);
    kdf(ck, psk, 32, t, k);
    hash2(h, h, 32, t, 32);
    seal(r + 44, k, 0, h, 32, NULL, 0);
    mac1(r + 60, HENGE_PHONE_PUBLIC, r, 60);

    session_t *s = &sessions[next_session++ % SESSIONS];
    memset(s, 0, sizeof *s);
    s->used = true;
    s->ours = ours;
    s->theirs = le32(m + 4);
    // Transport keys: the initiator's sending key comes first.
    memcpy(s->recv, ck, 32);
    kdf(s->recv, NULL, 0, s->send, NULL);
    crypto_wipe(secret, sizeof secret);
    return true;
}

/// A transport message in; returns the length of the reply in `out`, or 0 for none.
static size_t transport(const uint8_t *m, size_t n, uint8_t *out) {
    static uint8_t plain[65536];
    session_t *s = NULL;
    for (int i = 0; i < SESSIONS; i++)
        if (sessions[i].used && sessions[i].ours == le32(m + 4)) s = &sessions[i];
    if (!s) return 0;
    uint64_t counter = (uint64_t)le32(m + 8) | (uint64_t)le32(m + 12) << 32;
    if (!open_box(plain, s->recv, counter, NULL, 0, m + 16, n - 16)) return 0;
    size_t len = n - 32;

    static const uint8_t target[4] = {10, 7, 0, 1};
    if (len < 20 || plain[0] >> 4 != 4 || memcmp(plain + 16, target, 4) != 0) return 0; // also drops keepalives
    uint8_t source[4];
    memcpy(source, plain + 12, 4);
    memcpy(plain + 12, plain + 16, 4);
    memcpy(plain + 16, source, 4);

    memset(out, 0, 4);
    out[0] = 4;
    put32(out + 4, s->theirs);
    put32(out + 8, (uint32_t)s->counter);
    put32(out + 12, (uint32_t)(s->counter >> 32));
    seal(out + 16, s->send, s->counter++, NULL, 0, plain, len);
    atomic_fetch_add(&reflected, 1);
    return len + 32;
}

static void *serve(void *unused) {
    (void)unused;
    static uint8_t in[65536], out[65536];
    while (atomic_load(&running)) {
        struct pollfd p = {.fd = sock, .events = POLLIN};
        if (poll(&p, 1, 200) <= 0) continue;
        struct sockaddr_in from;
        socklen_t fn = sizeof from;
        ssize_t n = recvfrom(sock, in, sizeof in, 0, (struct sockaddr *)&from, &fn);
        if (n < 32) continue;
        size_t reply = 0;
        if (in[0] == 1 && n == 148) reply = handshake(in, out) ? 92 : 0;
        else if (in[0] == 4) reply = transport(in, (size_t)n, out);
        if (reply) sendto(sock, out, reply, 0, (struct sockaddr *)&from, fn);
    }
    return NULL;
}

int henge_loopback_start(void) {
    if (atomic_load(&running)) return 0;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return errno;
    int size = 1 << 20;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof size);
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof size);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(PORT)};
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)&a, sizeof a) != 0) {
        int err = errno;
        close(fd);
        return err;
    }
    sock = fd;
    memset(sessions, 0, sizeof sessions);
    atomic_store(&reflected, 0);
    atomic_store(&running, true);
    int err = pthread_create(&thread, NULL, serve, NULL);
    if (err) {
        atomic_store(&running, false);
        close(fd);
        sock = -1;
    }
    return err;
}

void henge_loopback_stop(void) {
    if (!atomic_exchange(&running, false)) return;
    pthread_join(thread, NULL);
    close(sock);
    sock = -1;
}

int henge_loopback_reflected(void) { return atomic_load(&reflected); }

bool henge_loopback_wait(int seconds) {
    time_t end = time(NULL) + seconds;
    do {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) return false;
        fcntl(fd, F_SETFL, O_NONBLOCK);
        struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(62078)}; // lockdownd, always listening
        inet_pton(AF_INET, "10.7.0.1", &a.sin_addr);
        bool ok = connect(fd, (struct sockaddr *)&a, sizeof a) == 0;
        if (!ok && errno == EINPROGRESS) {
            struct pollfd p = {.fd = fd, .events = POLLOUT};
            int err = 0;
            socklen_t en = sizeof err;
            ok = poll(&p, 1, 2000) == 1 && getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &en) == 0 && err == 0;
        }
        close(fd);
        if (ok) return true;
        usleep(500000);
    } while (time(NULL) < end);
    return false;
}
