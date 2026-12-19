#include "warp.h"
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <wincrypt.h>
#endif

namespace ajk {
namespace {

const char* kApiHost = "api.cloudflareclient.com";
const char* kApiPath = "/v0a1922/reg";
const struct { const char* host; int port; } kEndpoints[] = {
    {"162.159.192.1", 2408}, {"162.159.195.1", 500}, {"188.114.96.1", 1701}, {"188.114.97.1", 4500}};
const int kEndpointCount = 4;
const int64_t kWindow = 2048, kRekeyMs = 120000, kRejectMs = 180000, kRetryMs = 1500, kKeepaliveMs = 20000, kDeadMs = 15000;
const size_t kQueueMax = 256;

int64_t nowMs() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count() + 1000000000LL;
}

void le32(uint8_t* b, uint32_t v) { for (int i = 0; i < 4; i++) b[i] = (uint8_t)(v >> (8 * i)); }
uint32_t le32(const uint8_t* b) { return b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16 | (uint32_t)b[3] << 24; }
void be16(uint8_t* b, uint16_t v) { b[0] = (uint8_t)(v >> 8); b[1] = (uint8_t)v; }
uint16_t be16(const uint8_t* b) { return (uint16_t)(b[0] << 8 | b[1]); }

void nonceOf(uint64_t n, uint8_t out[12]) { memset(out, 0, 4); for (int i = 0; i < 8; i++) out[4 + i] = (uint8_t)(n >> (8 * i)); }

uint16_t csum(const uint8_t* d, size_t n, uint32_t acc = 0) {
    for (size_t i = 0; i + 1 < n; i += 2) acc += (uint32_t)d[i] << 8 | d[i + 1];
    if (n & 1) acc += (uint32_t)d[n - 1] << 8;
    while (acc >> 16) acc = (acc & 0xffff) + (acc >> 16);
    return (uint16_t)~acc;
}

Bytes cat(const Bytes& a, const Bytes& b) { Bytes o(a); o.insert(o.end(), b.begin(), b.end()); return o; }
Bytes str(const char* s) { return Bytes(s, s + strlen(s)); }

std::vector<Bytes> kdf(const Bytes& key, const Bytes& input, int n) {
    Bytes t0 = hmacBlake2s(key, input), t;
    std::vector<Bytes> out;
    for (int i = 1; i <= n; i++) { Bytes in(t); in.push_back((uint8_t)i); t = hmacBlake2s(t0, in); out.push_back(t); }
    return out;
}

Bytes seal0(const Bytes& key, const Bytes& ad, const Bytes& plain) {
    uint8_t z[12] = {0};
    return chachaPolySeal(key.data(), z, ad.data(), ad.size(), plain.data(), plain.size());
}

uint32_t parseV4(const std::string& s) {
    unsigned a, b, c, d; char x;
    if (sscanf(s.c_str(), "%u.%u.%u.%u%c", &a, &b, &c, &d, &x) != 4 || a > 255 || b > 255 || c > 255 || d > 255) return 0;
    return a << 24 | b << 16 | c << 8 | d;
}

// ------------------------------------------------------------------ device file
std::string devicePath() {
#ifdef _WIN32
    char buf[MAX_PATH]; DWORD n = GetEnvironmentVariableA("APPDATA", buf, MAX_PATH);
    std::string dir = (n > 0 && n < MAX_PATH) ? std::string(buf, n) + "\\AJKVPN" : ".";
    CreateDirectoryA(dir.c_str(), nullptr);
    return dir + "\\warp-device.dat";
#else
    const char* h = getenv("HOME");
    return std::string(h ? h : ".") + "/.ajkvpn-warp-device.dat";
#endif
}

std::string protect(const std::string& plain) {
#ifdef _WIN32
    DATA_BLOB in{(DWORD)plain.size(), (BYTE*)plain.data()}, out{};
    if (CryptProtectData(&in, L"AJKVPN WARP", nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) {
        std::string r((const char*)out.pbData, out.cbData); LocalFree(out.pbData); return r;
    }
#endif
    return plain;
}

std::string unprotect(const std::string& blob) {
#ifdef _WIN32
    DATA_BLOB in{(DWORD)blob.size(), (BYTE*)blob.data()}, out{};
    if (CryptUnprotectData(&in, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) {
        std::string r((const char*)out.pbData, out.cbData); LocalFree(out.pbData); return r;
    }
    return "";
#else
    return blob;
#endif
}

// value of "key":"..." in a JSON text (first match); empty when missing
std::string jsonStr(const std::string& j, const std::string& key) {
    std::string k = "\"" + key + "\"";
    size_t p = j.find(k);
    if (p == std::string::npos) return "";
    p = j.find(':', p + k.size());
    if (p == std::string::npos) return "";
    p = j.find('"', p);
    if (p == std::string::npos) return "";
    size_t e = j.find('"', p + 1);
    if (e == std::string::npos) return "";
    return j.substr(p + 1, e - p - 1);
}

bool valid(const WarpDevice& d) { return d.priv.size() == 32 && d.peer.size() == 32 && d.clientId.size() == 3 && parseV4(d.v4) != 0; }

bool loadDevice(WarpDevice& d) {
    FILE* f = fopen(devicePath().c_str(), "rb");
    if (!f) return false;
    std::string blob; char buf[4096]; size_t n;
    while ((n = fread(buf, 1, sizeof buf, f)) > 0) blob.append(buf, n);
    fclose(f);
    std::string j = unprotect(blob);
    if (j.empty()) return false;
    WarpDevice x;
    if (!base64Decode(jsonStr(j, "priv"), x.priv) || !base64Decode(jsonStr(j, "peer"), x.peer) || !base64Decode(jsonStr(j, "cid"), x.clientId)) return false;
    x.v4 = jsonStr(j, "v4");
    x.at = atoll(jsonStr(j, "at").c_str());
    x.endpoint = atoi(jsonStr(j, "ep").c_str());
    if (!valid(x)) return false;
    d = x;
    return true;
}

// One HTTPS POST to Cloudflare's sign-up API (TLS 1.2 only: it refuses other versions). proxyPort > 0: through the local
// proxy (HTTP CONNECT -> the AJK server).
std::string post(const std::string& body, int proxyPort) {
    std::string err;
    SockPtr raw;
    if (proxyPort > 0) {
        raw = tcpConnect("127.0.0.1", proxyPort, 10000, err);
        if (!raw) throw IoError("local proxy: " + err);
        std::string c = std::string("CONNECT ") + kApiHost + ":443 HTTP/1.1\r\nHost: " + kApiHost + ":443\r\n\r\n";
        raw->setReadTimeout(15000);
        if (!raw->writeAll((const uint8_t*)c.data(), c.size())) throw IoError("local proxy closed");
        std::string head;
        if (!readHttpHead(*raw, head) || httpStatusLine(head).find(" 200") == std::string::npos) { raw->close(); throw IoError("through the server: " + httpStatusLine(head)); }
    } else {
        raw = tcpConnect(kApiHost, 443, 10000, err);
        if (!raw) throw IoError(err);
    }
    SockPtr s = tlsWrap(raw, kApiHost, false, err, false, true);
    if (!s) throw IoError("TLS: " + err);
    s->setReadTimeout(15000);
    std::string req = std::string("POST ") + kApiPath + " HTTP/1.0\r\nHost: " + kApiHost +
        "\r\nContent-Type: application/json; charset=UTF-8\r\nUser-Agent: okhttp/3.12.1\r\nCF-Client-Version: a-6.30-3596\r\nContent-Length: " +
        std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
    if (!s->writeAll((const uint8_t*)req.data(), req.size())) { s->close(); throw IoError("sign-up request not sent"); }
    std::string resp; uint8_t buf[4096]; long n;
    while (resp.size() < (1 << 20) && (n = s->read(buf, sizeof buf)) > 0) resp.append((const char*)buf, (size_t)n);
    s->close();
    size_t he = resp.find("\r\n\r\n");
    if (he == std::string::npos) throw IoError("no answer");
    std::string status = resp.substr(0, resp.find("\r\n"));
    if (status.find(" 200") == std::string::npos) throw IoError(status);
    return resp.substr(he + 4);
}

WarpDevice registerDevice(const Bytes& priv, int proxyPort) {
    uint8_t pub[32]; x25519Public(priv.data(), pub);
    char tos[64]; time_t t = time(nullptr); struct tm g;
#ifdef _WIN32
    gmtime_s(&g, &t);
#else
    gmtime_r(&t, &g);
#endif
    strftime(tos, sizeof tos, "%Y-%m-%dT%H:%M:%S.000Z", &g);
    std::string body = std::string("{\"install_id\":\"\",\"fcm_token\":\"\",\"tos\":\"") + tos + "\",\"key\":\"" + base64Encode(pub, 32) +
        "\",\"type\":\"Android\",\"model\":\"PC\",\"locale\":\"en_US\",\"warp_enabled\":true}";
    std::string j = post(body, proxyPort);
    WarpDevice d;
    d.priv = priv;
    std::string v4 = jsonStr(j, "v4");
    size_t sl = v4.find('/'); if (sl != std::string::npos) v4 = v4.substr(0, sl);
    d.v4 = v4;
    d.at = (int64_t)time(nullptr);
    if (!base64Decode(jsonStr(j, "public_key"), d.peer) || !base64Decode(jsonStr(j, "client_id"), d.clientId) || !valid(d))
        throw IoError("Cloudflare WARP sign-up: unexpected answer");
    return d;
}

}  // namespace

void warpSave(const WarpDevice& d) {
    std::string j = "{\"priv\":\"" + base64Encode(d.priv) + "\",\"peer\":\"" + base64Encode(d.peer) + "\",\"cid\":\"" + base64Encode(d.clientId) +
        "\",\"v4\":\"" + d.v4 + "\",\"at\":\"" + std::to_string(d.at) + "\",\"ep\":\"" + std::to_string(d.endpoint) + "\"}";
    std::string blob = protect(j);
    FILE* f = fopen(devicePath().c_str(), "wb");
    if (!f) return;
    fwrite(blob.data(), 1, blob.size(), f);
    fclose(f);
}

void warpForget() { remove(devicePath().c_str()); }

WarpDevice warpDevice(int proxyPort) {
    WarpDevice d;
    if (loadDevice(d)) return d;
    Bytes priv(32);
    randomBytes(priv.data(), 32);
    priv[0] &= 248; priv[31] = (uint8_t)((priv[31] & 127) | 64);
    try {
        d = registerDevice(priv, proxyPort);
    } catch (const std::exception& e) {
        try { d = registerDevice(priv, 0); }
        catch (...) { throw IoError(std::string("Cloudflare WARP sign-up failed: ") + e.what()); }
    }
    warpSave(d);
    return d;
}

// ------------------------------------------------------------------ WireGuard (Noise_IKpsk2, no preshared key)

struct WarpPlane::Session {
    uint32_t local = 0, remote = 0;
    Bytes tx, rx;
    int64_t born = nowMs();
    std::atomic<uint64_t> counter{0};
    std::mutex m;
    int64_t top = -1;
    uint64_t seen[kWindow / 64] = {};
    void bit(int64_t i, bool on) { uint64_t& w = seen[(i % kWindow) / 64]; uint64_t b = 1ULL << (i % 64); w = on ? (w | b) : (w & ~b); }
    bool fresh(int64_t n) {
        std::lock_guard<std::mutex> g(m);
        if (n < 0 || n <= top - kWindow) return false;
        if (n > top) {
            if (n - top >= kWindow) memset(seen, 0, sizeof seen);
            else for (int64_t i = top + 1; i <= n; i++) bit(i, false);
            top = n;
        } else if ((seen[(n % kWindow) / 64] >> (n % 64)) & 1) return false;
        bit(n, true);
        return true;
    }
};

struct WarpPlane::Pending { uint32_t local; Bytes e, c, h; int64_t at; };

WarpPlane::WarpPlane(const WarpDevice& d, Opener open, Sink sink)
    : priv_(d.priv), peer_(d.peer), reserved_(d.clientId), addr_(parseV4(d.v4)), open_(std::move(open)), sink_(std::move(sink)) {
    pub_.resize(32); x25519Public(priv_.data(), pub_.data());
    staticDh_.resize(32); x25519(priv_.data(), peer_.data(), staticDh_.data());
    mac1Key_ = blake2s(str("mac1----"), peer_);
    ep_ = d.endpoint;
    lastTx_ = nowMs();
}

WarpPlane::~WarpPlane() { stop(); }

int WarpPlane::endpoint() const { return (int)(ep_.load() % kEndpointCount); }

bool WarpPlane::connect(int timeoutMs) {
    run_ = true;
    link_ = std::thread([this] { linkLoop(); });
    timer_ = std::thread([this] { timerLoop(); });
    sender_ = std::thread([this] { sendLoop(); });
    std::unique_lock<std::mutex> g(upMu_);
    upCv_.wait_for(g, std::chrono::milliseconds(timeoutMs), [this] { return upDone_ || !run_; });
    return upDone_ && run_;
}

void WarpPlane::stop() {
    bool was = run_.exchange(false);
    { std::lock_guard<std::mutex> g(upMu_); upCv_.notify_all(); }
    { std::lock_guard<std::mutex> g(qMu_); qCv_.notify_all(); }
    closeWire();
    if (!was) return;
    if (link_.joinable()) link_.join();
    if (timer_.joinable()) timer_.join();
    if (sender_.joinable()) sender_.join();
}

void WarpPlane::closeWire() {
    TunnelPtr w;
    { std::lock_guard<std::mutex> g(wireMu_); w = wire_; }
    if (w) w->close();
}

void WarpPlane::reconnect() { closeWire(); }

void WarpPlane::input(const uint8_t* p, size_t n) {
    if (n < 20 || (p[0] >> 4) != 4) return;                       // IPv6 is not carried
    size_t h = (size_t)(p[0] & 15) * 4;
    // QUIC is refused (ICMP port unreachable): apps use TCP at once instead of waiting for QUIC to time out
    if (p[9] == 17 && n >= h + 4 && be16(p + h + 2) == 443) { refuse(p, n, h); return; }
    std::shared_ptr<Session> s;
    { std::lock_guard<std::mutex> g(mu_); s = cur_; }
    if (!s || nowMs() - s->born > kRejectMs) return;               // no session: dropped, like on any lossy link
    data(s, p, n);
    int64_t z = 0; unanswered_.compare_exchange_strong(z, nowMs());
    up_ += n;
}

void WarpPlane::refuse(const uint8_t* p, size_t n, size_t h) {
    size_t q = n < h + 8 ? n : h + 8;
    Bytes r(28 + q, 0);
    r[0] = 0x45; r[8] = 64; r[9] = 1;
    be16(&r[2], (uint16_t)r.size());
    memcpy(&r[12], p + 16, 4); memcpy(&r[16], p + 12, 4);
    be16(&r[10], csum(r.data(), 20));
    r[20] = 3; r[21] = 3;
    memcpy(&r[28], p, q);
    be16(&r[22], csum(&r[20], r.size() - 20));
    sink_(r.data(), r.size());
}

void WarpPlane::data(const std::shared_ptr<Session>& s, const uint8_t* p, size_t n) {
    uint64_t c = s->counter++;
    Bytes padded((n + 15) / 16 * 16, 0);
    if (n) memcpy(padded.data(), p, n);
    uint8_t nonce[12]; nonceOf(c, nonce);
    Bytes ct = chachaPolySeal(s->tx.data(), nonce, nullptr, 0, padded.data(), padded.size());
    Bytes m(16, 0);
    m[0] = 4;
    le32(&m[4], s->remote);
    for (int i = 0; i < 8; i++) m[8 + i] = (uint8_t)(c >> (8 * i));
    m.insert(m.end(), ct.begin(), ct.end());
    transmit(std::move(m));
}

void WarpPlane::transmit(Bytes m) {
    memcpy(&m[1], reserved_.data(), 3);                            // WARP's client id, after the MAC
    { std::lock_guard<std::mutex> g(wireMu_); if (!wire_) return; }
    std::lock_guard<std::mutex> g(qMu_);
    if (queue_.size() >= kQueueMax) return;                        // full: dropped, TCP slows down instead of a growing queue
    queue_.push_back(std::move(m));
    qCv_.notify_one();
}

void WarpPlane::sendLoop() {
    while (run_) {
        Bytes m;
        {
            std::unique_lock<std::mutex> g(qMu_);
            qCv_.wait(g, [this] { return !queue_.empty() || !run_; });
            if (!run_) return;
            m = std::move(queue_.front()); queue_.pop_front();
        }
        TunnelPtr w;
        { std::lock_guard<std::mutex> g(wireMu_); w = wire_; }
        if (!w) continue;
        try { w->send(m.data(), m.size()); lastTx_ = nowMs(); }
        catch (...) { w->close(); }                                // linkLoop opens the next one
    }
}

void WarpPlane::linkLoop() {
    while (run_) {
        TunnelPtr w;
        try {
            const auto& e = kEndpoints[endpoint()];
            w = open_(e.host, e.port);
            { std::lock_guard<std::mutex> g(qMu_); queue_.clear(); }
            { std::lock_guard<std::mutex> g(wireMu_); wire_ = w; }
            if (!run_) break;
            std::shared_ptr<Session> s;
            { std::lock_guard<std::mutex> g(mu_); s = cur_; }
            if (s && nowMs() - s->born < kRekeyMs) data(s, nullptr, 0); else handshake();
            Bytes m;
            while (run_ && w->recv(m)) receive(m);
        } catch (...) {}
        { std::lock_guard<std::mutex> g(wireMu_); if (wire_ == w) wire_.reset(); }
        if (w) try { w->close(); } catch (...) {}
        for (int i = 0; i < 3 && run_; i++) std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
}

void WarpPlane::timerLoop() {
    while (run_) {
        std::this_thread::sleep_for(std::chrono::milliseconds(250));
        { std::lock_guard<std::mutex> g(wireMu_); if (!wire_) continue; }
        int64_t t = nowMs();
        std::shared_ptr<Session> s; std::shared_ptr<Pending> p; int tries;
        { std::lock_guard<std::mutex> g(mu_); s = cur_; p = pending_; tries = tries_; }
        int64_t ua = unanswered_;
        if (p) {
            if (t - p->at < kRetryMs) continue;
            if (tries % 2 == 0) { ep_++; { std::lock_guard<std::mutex> g(mu_); pending_.reset(); } closeWire(); }   // this address does not answer: the next
            else handshake();
        } else if (!s || t - s->born > kRekeyMs || (ua != 0 && t - ua > kDeadMs)) {
            handshake();
        } else if (t - lastTx_ > kKeepaliveMs) {
            data(s, nullptr, 0);
        }
    }
}

Bytes WarpPlane::stamp() {   // TAI64N, always newer than the one before. Caller holds mu_.
    int64_t ms = (int64_t)std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
    if (ms <= lastStamp_) ms = lastStamp_ + 1;
    lastStamp_ = ms;
    uint64_t sec = 0x400000000000000aULL + (uint64_t)(ms / 1000);
    uint32_t ns = (uint32_t)(ms % 1000) * 1000000u;
    Bytes b(12);
    for (int i = 0; i < 8; i++) b[i] = (uint8_t)(sec >> (56 - 8 * i));
    for (int i = 0; i < 4; i++) b[8 + i] = (uint8_t)(ns >> (24 - 8 * i));
    return b;
}

void WarpPlane::handshake() {
    Bytes m(148, 0);
    {
        std::lock_guard<std::mutex> g(mu_);
        tries_++;
        Bytes e(32); randomBytes(e.data(), 32);
        e[0] &= 248; e[31] = (uint8_t)((e[31] & 127) | 64);
        Bytes ePub(32); x25519Public(e.data(), ePub.data());
        Bytes c = blake2s(str("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"));
        Bytes h = blake2s(blake2s(c, str("WireGuard v1 zx2c4 Jason@zx2c4.com")), peer_);
        uint32_t local; randomBytes((uint8_t*)&local, 4);
        m[0] = 1;
        le32(&m[4], local);
        memcpy(&m[8], ePub.data(), 32);
        c = kdf(c, ePub, 1)[0];
        h = blake2s(h, ePub);
        Bytes dh(32); x25519(e.data(), peer_.data(), dh.data());
        auto k = kdf(c, dh, 2);
        c = k[0];
        Bytes st = seal0(k[1], h, pub_);
        memcpy(&m[40], st.data(), 48);
        h = blake2s(h, st);
        k = kdf(c, staticDh_, 2);
        c = k[0];
        Bytes ts = seal0(k[1], h, stamp());
        memcpy(&m[88], ts.data(), 28);
        h = blake2s(h, ts);
        Bytes mac = blake2sKeyed16(mac1Key_, Bytes(m.begin(), m.begin() + 116));
        memcpy(&m[116], mac.data(), 16);
        pending_ = std::make_shared<Pending>(Pending{local, e, c, h, nowMs()});
    }
    transmit(std::move(m));
}

void WarpPlane::receive(Bytes& m) {
    if (m.size() < 32) return;
    m[1] = m[2] = m[3] = 0;
    if (m[0] == 2 && m.size() == 92) response(m);
    else if (m[0] == 4) transport(m);
}

void WarpPlane::response(const Bytes& m) {
    std::shared_ptr<Session> n;
    {
        std::lock_guard<std::mutex> g(mu_);
        auto p = pending_;
        if (!p || le32(&m[8]) != p->local) return;
        Bytes er(m.begin() + 12, m.begin() + 44);
        Bytes c = kdf(p->c, er, 1)[0];
        Bytes h = blake2s(p->h, er);
        Bytes d1(32), d2(32);
        x25519(p->e.data(), er.data(), d1.data());
        c = kdf(c, d1, 1)[0];
        x25519(priv_.data(), er.data(), d2.data());
        c = kdf(c, d2, 1)[0];
        auto k = kdf(c, Bytes(32, 0), 3);
        h = blake2s(h, k[1]);
        uint8_t z[12] = {0}; Bytes empty;
        if (!chachaPolyOpen(k[2].data(), z, h.data(), h.size(), &m[44], 16, empty)) return;
        auto keys = kdf(k[0], Bytes(), 2);
        n = std::make_shared<Session>();
        n->local = p->local; n->remote = le32(&m[4]); n->tx = keys[0]; n->rx = keys[1];
        prev_ = cur_; cur_ = n;
        pending_.reset();
        tries_ = 0;
    }
    unanswered_ = 0;
    data(n, nullptr, 0);                                           // the peer may only send after it saw a packet of the new session
    { std::lock_guard<std::mutex> g(upMu_); upDone_ = true; upCv_.notify_all(); }
}

void WarpPlane::transport(const Bytes& m) {
    uint32_t idx = le32(&m[4]);
    std::shared_ptr<Session> s;
    {
        std::lock_guard<std::mutex> g(mu_);
        if (cur_ && cur_->local == idx) s = cur_;
        else if (prev_ && prev_->local == idx) s = prev_;
    }
    if (!s || nowMs() - s->born > kRejectMs) return;
    uint64_t c = 0;
    for (int i = 7; i >= 0; i--) c = c << 8 | m[8 + i];
    uint8_t nonce[12]; nonceOf(c, nonce);
    Bytes p;
    if (!chachaPolyOpen(s->rx.data(), nonce, nullptr, 0, &m[16], m.size() - 16, p)) return;
    if (!s->fresh((int64_t)c)) return;
    unanswered_ = 0;
    if (p.size() < 20 || (p[0] >> 4) != 4) return;                 // keep-alive, or IPv6
    size_t l = be16(&p[2]);
    if (l < 20 || l > p.size()) return;
    if (takeProbe(p.data(), l)) return;
    down_ += l;
    sink_(p.data(), l);
}

// ------------------------------------------------------------------ "online" check: a DNS answer through WARP

bool WarpPlane::takeProbe(const uint8_t* p, size_t n) {
    size_t h = (size_t)(p[0] & 15) * 4;
    if (p[9] != 17 || n < h + 8 + 12) return false;
    std::lock_guard<std::mutex> g(probeMu_);
    if (!probeWaiting_ || be16(p + h) != 53 || be16(p + h + 2) != probePort_) return false;
    const uint8_t* d = p + h + 8;
    if (d[0] == probeId_[0] && d[1] == probeId_[1] && be16(d + 6) > 0) { probeGot_ = true; probeCv_.notify_all(); }
    return true;
}

bool WarpPlane::online(int timeoutMs) {
    Bytes q;
    uint8_t id[2]; randomBytes(id, 2);
    const uint8_t head[12] = {id[0], id[1], 1, 0, 0, 1, 0, 0, 0, 0, 0, 0};
    q.assign(head, head + 12);
    for (const char* l : {"speed", "cloudflare", "com"}) { q.push_back((uint8_t)strlen(l)); q.insert(q.end(), l, l + strlen(l)); }
    const uint8_t tail[5] = {0, 0, 1, 0, 1};
    q.insert(q.end(), tail, tail + 5);
    uint16_t port; randomBytes((uint8_t*)&port, 2); port = (uint16_t)(40000 + port % 20000);
    Bytes pk(28 + q.size(), 0);
    pk[0] = 0x45; pk[8] = 64; pk[9] = 17;
    be16(&pk[2], (uint16_t)pk.size());
    for (int i = 0; i < 4; i++) pk[12 + i] = (uint8_t)(addr_ >> (24 - 8 * i));
    pk[16] = 1; pk[17] = 1; pk[18] = 1; pk[19] = 1;                  // 1.1.1.1
    be16(&pk[10], csum(pk.data(), 20));
    be16(&pk[20], port); be16(&pk[22], 53); be16(&pk[24], (uint16_t)(8 + q.size()));
    memcpy(&pk[28], q.data(), q.size());
    uint8_t ph[12] = {0};
    memcpy(ph, &pk[12], 8); ph[9] = 17; be16(ph + 10, (uint16_t)(8 + q.size()));
    uint32_t acc = 0;
    for (int i = 0; i < 12; i += 2) acc += (uint32_t)ph[i] << 8 | ph[i + 1];
    uint16_t ck = csum(&pk[20], pk.size() - 20, acc);
    be16(&pk[26], ck ? ck : 0xffff);
    { std::lock_guard<std::mutex> g(probeMu_); probePort_ = port; probeId_[0] = id[0]; probeId_[1] = id[1]; probeWaiting_ = true; probeGot_ = false; }
    auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
    bool ok = false;
    while (!ok && std::chrono::steady_clock::now() < end && run_) {
        std::shared_ptr<Session> s;
        { std::lock_guard<std::mutex> g(mu_); s = cur_; }
        if (s) data(s, pk.data(), pk.size());
        std::unique_lock<std::mutex> g(probeMu_);
        ok = probeCv_.wait_for(g, std::chrono::milliseconds(1500), [this] { return probeGot_; });
    }
    std::lock_guard<std::mutex> g(probeMu_);
    probeWaiting_ = false;
    return ok;
}

}  // namespace ajk
