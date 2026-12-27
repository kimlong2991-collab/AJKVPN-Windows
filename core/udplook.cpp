#include "udplook.h"
#include <cstring>
#ifdef AJK_WITH_TLS
#include <openssl/evp.h>
#endif

namespace ajk {
namespace udp {

const char* const LOOK_NAME[LOOK_COUNT] = {"plain", "quic", "rtp", "dtls", "turn"};

static Bytes rnd(size_t n) { Bytes b(n); randomBytes(b.data(), n); return b; }
static void add(Bytes& to, const Bytes& b) { to.insert(to.end(), b.begin(), b.end()); }
static void add(Bytes& to, const uint8_t* b, size_t n) { to.insert(to.end(), b, b + n); }

LookPath::LookPath(int l) : look(l), t0_(std::chrono::steady_clock::now()) {
    uint8_t r[8]; randomBytes(r, 8); randomBytes(id_, 8);
    seq_ = ((uint32_t)r[0] << 8 | r[1]) % 20000; ts_ = (uint32_t)r[4] << 24 | (uint32_t)r[5] << 16 | (uint32_t)r[6] << 8 | r[7];
}

Bytes LookPath::hello() const {
    if (look == LOOK_QUIC) return quicHello(id_);
    if (look == LOOK_RTP || look == LOOK_TURN) {              // STUN binding request, as every call begins
        Bytes b{0, 1, 0, 8, 0x21, 0x12, 0xa4, 0x42};
        add(b, rnd(12)); add(b, Bytes{0x80, 0x22, 0, 4, 'c', 'a', 'l', 'l'});       // SOFTWARE
        return b;
    }
    if (look == LOOK_DTLS) {                                  // ClientHello as before the media of a call (WebRTC)
        Bytes b(27);
        b[0] = 0x16; b[1] = 0xfe; b[2] = 0xfd; b[12] = 12 + 63;
        b[13] = 1; b[16] = 63; b[24] = 63;                    // handshake: client hello, one piece
        b[25] = 0xfe; b[26] = 0xfd;
        add(b, rnd(32));
        // no session, no cookie, 3 cipher suites, no compression, extensions: groups, srtp
        add(b, Bytes{0, 0, 0, 6, 0xc0, 0x2b, 0xc0, 0x2f, 0x00, 0x9c, 1, 0, 0, 15, 0, 10, 0, 4, 0, 2, 0, 0x17, 0, 14, 0, 3, 0, 1, 0});
        return b;
    }
    return {};
}

Bytes LookPath::wrap(const Bytes& d) {
    seq_++;
    Bytes b; b.reserve(13 + d.size());
    const uint8_t s3 = (uint8_t)(seq_ >> 24), s2 = (uint8_t)(seq_ >> 16), s1 = (uint8_t)(seq_ >> 8), s0 = (uint8_t)seq_, l1 = (uint8_t)(d.size() >> 8), l0 = (uint8_t)d.size();
    if (look == LOOK_QUIC) { b.push_back((uint8_t)(0x40 | (d[0] & 0x3f))); add(b, id_, 8); }
    else if (look == LOOK_RTP) {
        const uint32_t t = ts_ + (uint32_t)(std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now() - t0_).count() / 11111);      // 90 kHz, video
        b = {0x80, 96, s1, s0, (uint8_t)(t >> 24), (uint8_t)(t >> 16), (uint8_t)(t >> 8), (uint8_t)t}; add(b, id_, 4);
    } else if (look == LOOK_DTLS) b = {0x17, 0xfe, 0xfd, 0, 1, 0, 0, s3, s2, s1, s0, l1, l0};
    else if (look == LOOK_TURN) b = {0x40, 1, l1, l0};
    add(b, d);
    return b;
}

long lookStrip(int look, const uint8_t* b, size_t n) {
    long at = -1;
    if (!n) return -1;
    switch (look) {
        case LOOK_QUIC: if ((b[0] & 0xc0) == 0x40) at = 1; else if ((b[0] & 0xf0) == 0xe0) at = 17; break;     // the first ones: a "handshake" packet, see udplook.rs
        case LOOK_RTP: if (b[0] == 0x80) at = 12; break;
        case LOOK_DTLS: if (b[0] == 0x17) at = 13; break;
        case LOOK_TURN: if (b[0] == 0x40) at = 4; break;
        default: at = 0;
    }
    return at >= (long)n ? -1 : at;
}

#ifdef AJK_WITH_TLS
// TLS 1.3 HKDF-Expand-Label, up to 32 bytes
static Bytes label(const Bytes& secret, const std::string& name, size_t n) {
    const std::string l = "tls13 " + name;
    Bytes o{0, (uint8_t)n, (uint8_t)l.size()};
    o.insert(o.end(), l.begin(), l.end()); o.push_back(0); o.push_back(1);
    Bytes r = hmacSha256(secret, o); r.resize(n);
    return r;
}

// The first packet of a QUIC v1 connection (Initial, RFC 9001) with a TLS ClientHello, without a server name as for a server known by its
// IP address. It carries nothing of ours and our server ignores it.
Bytes quicHello(const uint8_t dcid[8]) {
    constexpr size_t SIZE = 1200, HEAD = 1 + 4 + 1 + 8 + 1 + 1 + 2 + 4;     // HEAD ends with the packet number, 4 bytes = 0
    Bytes e;
    auto ext = [&](uint8_t t, const Bytes& d) { add(e, Bytes{0, t, (uint8_t)(d.size() >> 8), (uint8_t)d.size()}); add(e, d); };
    ext(5, {1, 0, 0, 0, 0});                                                                              // status_request
    ext(10, {0, 6, 0, 0x1d, 0, 0x17, 0, 0x18});                                                           // groups: x25519, P-256, P-384
    ext(13, {0, 0x12, 4, 3, 8, 4, 4, 1, 5, 3, 8, 5, 5, 1, 8, 6, 6, 1, 2, 1});                             // signature algorithms
    ext(16, {0, 3, 2, 0x68, 0x33});                                                                       // ALPN h3
    ext(18, {});
    ext(43, {2, 3, 4});                                                                                   // TLS 1.3
    ext(45, {1, 1});
    Bytes ks{0, 0x24, 0, 0x1d, 0, 0x20}; add(ks, rnd(32)); ext(51, ks);                                   // key share
    // transport parameters: idle 30 s, 1472, windows as Hysteria has them (8 MB / 20 MB), 1024 streams, empty source id
    ext(57, {1, 4, 0x80, 0, 0x75, 0x30, 3, 2, 0x45, 0xc0, 4, 4, 0x81, 0x40, 0, 0, 5, 4, 0x80, 0x80, 0, 0, 6, 4, 0x80, 0x80, 0, 0, 7, 4, 0x80, 0x80, 0, 0, 8, 2, 0x44, 0, 9, 2, 0x44, 0, 0x0f, 0});
    Bytes h{3, 3}; add(h, rnd(32));
    add(h, Bytes{0, 0, 6, 0x13, 1, 0x13, 2, 0x13, 3, 1, 0, (uint8_t)(e.size() >> 8), (uint8_t)e.size()});  // no session id in QUIC, 3 cipher suites
    add(h, e);
    Bytes hello{1, 0, (uint8_t)(h.size() >> 8), (uint8_t)h.size()}; add(hello, h);

    const Bytes salt{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a};
    const Bytes secret = label(hmacSha256(salt, dcid, 8), "client in", 32);
    const Bytes key = label(secret, "quic key", 16), iv = label(secret, "quic iv", 12), hp = label(secret, "quic hp", 16);
    Bytes p(SIZE);
    p[0] = 0xc3; p[4] = 1; p[5] = 8; memcpy(p.data() + 6, dcid, 8);
    const size_t len = SIZE - HEAD + 4;
    p[16] = (uint8_t)(0x40 | len >> 8); p[17] = (uint8_t)len;
    Bytes plain(SIZE - HEAD - 16);                                          // CRYPTO frame, the rest is padding (0)
    plain[0] = 6; plain[2] = (uint8_t)(0x40 | hello.size() >> 8); plain[3] = (uint8_t)hello.size();
    memcpy(plain.data() + 4, hello.data(), hello.size());
    std::unique_ptr<EVP_CIPHER_CTX, void (*)(EVP_CIPHER_CTX*)> c(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    int k = 0; uint8_t mask[32];
    if (!c || EVP_EncryptInit_ex(c.get(), EVP_aes_128_gcm(), nullptr, key.data(), iv.data()) != 1
        || EVP_EncryptUpdate(c.get(), nullptr, &k, p.data(), (int)HEAD) != 1
        || EVP_EncryptUpdate(c.get(), p.data() + HEAD, &k, plain.data(), (int)plain.size()) != 1
        || EVP_EncryptFinal_ex(c.get(), p.data() + SIZE - 16, &k) != 1
        || EVP_CIPHER_CTX_ctrl(c.get(), EVP_CTRL_GCM_GET_TAG, 16, p.data() + SIZE - 16) != 1) return {};
    c.reset(EVP_CIPHER_CTX_new());
    if (!c || EVP_EncryptInit_ex(c.get(), EVP_aes_128_ecb(), nullptr, hp.data(), nullptr) != 1 || EVP_CIPHER_CTX_set_padding(c.get(), 0) != 1
        || EVP_EncryptUpdate(c.get(), mask, &k, p.data() + HEAD, 16) != 1) return {};
    p[0] ^= mask[0] & 0x0f;
    for (size_t i = 0; i < 4; i++) p[HEAD - 4 + i] ^= mask[1 + i];
    return p;
}
#else
Bytes quicHello(const uint8_t*) { return {}; }
#endif

}  // namespace udp
}  // namespace ajk
