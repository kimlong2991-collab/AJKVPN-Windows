#include "udplink.h"
#include <algorithm>
#include <chrono>
#include <cstring>
#include <ctime>
#include <thread>
#if defined(_WIN32)
  #define WIN32_LEAN_AND_MEAN
  #define NOMINMAX
  #include <windows.h>
  #include <mmsystem.h>
  #pragma comment(lib, "winmm.lib")
#endif

namespace ajk {
Bytes encodeCommand(int cmd, const std::string& host, int port, int cc);      // ajk.cpp
namespace udp {
namespace {
constexpr int64_t CONNECT_US = 8000000, IDLE_US = 3000000;       // IDLE: without any answer while one is due: log in anew
constexpr int MTU = 1400, ASK_TRIES = 12, ENOUGH = 5, BIG_TRIES = 44, BIG_ENOUGH = 32;
constexpr size_t OUT_QUEUE = 4096;
int maxPayload(bool v6) { return MTU - (v6 ? 48 : 28); }
std::string trim(const std::string& s) { const size_t a = s.find_first_not_of(" \t\r\n"), b = s.find_last_not_of(" \t\r\n"); return a == std::string::npos ? "" : s.substr(a, b - a + 1); }
std::string lower(std::string s) { for (auto& c : s) c = (char)tolower((unsigned char)c); return s; }
std::string bare(const std::string& h0) { const std::string h = trim(h0); return h.size() > 2 && h.front() == '[' && h.back() == ']' ? h.substr(1, h.size() - 2) : h; }
Bytes bytes(const std::string& s) { return Bytes(s.begin(), s.end()); }
Bytes rnd(size_t n) { Bytes b(n); randomBytes(b.data(), n); return b; }
void add(Bytes& to, const Bytes& b) { to.insert(to.end(), b.begin(), b.end()); }
auto us(int64_t t) { return std::chrono::microseconds(t); }
#if defined(_WIN32)
struct Fine { Fine() { timeBeginPeriod(1); } ~Fine() { timeEndPeriod(1); } };     // waits end after 1 ms, not 16: packets leave evenly
#else
struct Fine { Fine() {} ~Fine() {} };
#endif
}  // namespace

// ================================================================================ connections of the apps
class TcpTunnel : public Tunnel {
public:
    TcpTunnel(std::shared_ptr<Link> l, Link::LiveP v, StreamP s) : l_(std::move(l)), v_(std::move(v)), s_(std::move(s)) {}
    ~TcpTunnel() override { close(); }
    void send(const uint8_t* d, size_t n) override {
        Link::Guard g(l_->m_);
        while (n) {
            const int64_t now = nowUs();
            const long k = v_->s.write(now, *s_, d, n);
            if (k < 0) throw IoError("connection closed");
            if (k) { l_->pump(now); d += k; n -= (size_t)k; }
            else s_->cv.wait(g);
        }
    }
    void sendEof() override { Link::Guard g(l_->m_); if (v_->s.dead < 0 && !s_->dead) { v_->s.finish(s_); l_->pump(nowUs()); } }
    void awaitConnected() override {
        std::lock_guard<std::mutex> g(first_);
        if (checked_) return;
        Bytes d;
        if (!next(d) || d.empty()) throw IoError("closed");
        if (d[0] != 0) throw IoError("remote connect failed");
        checked_ = true; rest_.assign(d.begin() + 1, d.end());
    }
    bool recv(Bytes& out) override {
        awaitConnected();
        { std::lock_guard<std::mutex> g(first_); if (!rest_.empty()) { out = std::move(rest_); rest_.clear(); return true; } }
        return next(out);
    }
    void close() override {
        Link::Guard g(l_->m_);
        if (closed_) return;
        closed_ = true;
        v_->s.closeStream(s_);
        s_->dead = true; s_->cv.notify_all();
        l_->pump(nowUs());
    }
    void lowLatency() override {}
private:
    std::shared_ptr<Link> l_; Link::LiveP v_; StreamP s_; std::mutex first_; bool checked_ = false, closed_ = false; Bytes rest_;
    bool next(Bytes& out) {                                      // false = the end
        Link::Guard g(l_->m_);
        for (;;) {
            const int r = v_->s.read(*s_, 65536, out);
            if (r == Session::GOT) { l_->pump(nowUs()); return true; }
            if (r == Session::END) { out.clear(); return false; }
            if (r == Session::GONE) throw IoError("connection closed");
            s_->cv.wait(g);
        }
    }
};

// One UDP flow of an app: its datagrams really travel as UDP.
class UdpTunnel : public Tunnel {
public:
    UdpTunnel(std::shared_ptr<Link> l, Link::LiveP v, FlowP f) : l_(std::move(l)), v_(std::move(v)), f_(std::move(f)) {}
    ~UdpTunnel() override { close(); }
    void send(const uint8_t* d, size_t n) override {
        Link::Guard g(l_->m_);
        if (v_->s.dead >= 0 || f_->closed) throw IoError("connection closed");
        const int64_t now = nowUs();
        v_->s.sendDgram(now, f_, d, n); l_->pump(now);
    }
    void sendEof() override {}
    void awaitConnected() override {}
    bool recv(Bytes& out) override {
        Link::Guard g(l_->m_);
        for (;;) {
            if (f_->take(out)) return true;
            if (f_->closed || v_->s.dead >= 0) { out.clear(); return false; }
            f_->cv.wait(g);
        }
    }
    void close() override { Link::Guard g(l_->m_); if (!f_->closed) { v_->s.closeFlow(f_); l_->pump(nowUs()); } }
    void lowLatency() override {}
private:
    std::shared_ptr<Link> l_; Link::LiveP v_; FlowP f_;
};

static std::string checkHost(const std::string& h) { const std::string b = bare(h); if (b.empty() || b.size() > 250) throw IoError("bad host"); return b; }

TunnelPtr Link::openTcp(const std::string& host, int port) {
    const std::string h = checkHost(host);
    Guard g(m_);
    LiveP v = session(g);
    StreamP s = v->s.openStream();
    Bytes head{(uint8_t)h.size()}; add(head, bytes(h)); head.push_back((uint8_t)(port >> 8)); head.push_back((uint8_t)port);
    const int64_t now = nowUs();
    if (v->s.write(now, *s, head.data(), head.size()) < 0) throw IoError("connection closed");
    auto t = std::make_shared<TcpTunnel>(shared_from_this(), v, s);
    pump(now);
    return t;
}
TunnelPtr Link::openUdp(const std::string& host, int port) {
    const std::string h = checkHost(host);
    Guard g(m_);
    LiveP v = session(g);
    return std::make_shared<UdpTunnel>(shared_from_this(), v, v->s.openFlow(h, port));
}

// ================================================================================ login
Link::Link(const Profile& p) : p_(p), host_(bare(p.address)), obfs_(sha256(bytes("AJK-UDP|" + trim(p.obfs)))) {
    maskKey(obfs_, pad_);
    int lo, hi; p.portRange(lo, hi);
    ways_.reset(new Ways(lo, hi, nowUs(), looks_));
}

// The open session; opens one when there is none. Several callers at once share one login.
Link::LiveP Link::session(Guard& l) {
    const int64_t end = nowUs() + CONNECT_US + 1500000;
    for (;;) {
        if (closed_) throw IoError("closed");
        if (live_ && live_->s.dead < 0) return live_;
        if (!connecting_) break;
        const int64_t left = end - nowUs();
        if (left <= 0) throw IoError("Server did not answer in time (UDP)");
        change_.wait_for(l, us(left));
        if (!connecting_ && !live_ && !failure_.empty() && nowUs() - failedAt_ < 300000) throw IoError(failure_);
    }
    connecting_ = true; live_ = nullptr;
    LiveP v;
    try { v = login(l); }
    catch (const std::exception& e) {
        connecting_ = false; waitCid_.clear(); answer_.reset();
        failure_ = e.what(); failedAt_ = nowUs();
        change_.notify_all();
        if (closed_ && !ticking_) closeSockets();
        throw;
    }
    connecting_ = false; waitCid_.clear();
    live_ = v; failure_.clear(); nudgeAt_ = 0;
    change_.notify_all();
    if (!ticking_) { ticking_ = true; outq_ = std::make_shared<Queue>(); auto self = shared_from_this(); std::thread([self] { self->tick(); }).detach(); }
    pump(nowUs());
    return v;
}

static std::string refused(int why) {
    return why == 1 ? "Client disabled, expired or over its traffic limit" : why == 2 ? "The PC clock is wrong: set date and time to automatic" : "The server refused the login";
}

// Lock held; lets go of it while it waits.
Link::LiveP Link::login(Guard& l) {
    NetAddr ip; const bool named = !ip.parse(host_);
    if (named) {
        std::string err; std::vector<std::string> ips;
        l.unlock();
        try { ips = resolveAll(host_, err); } catch (...) {}
        l.lock();
        if (ips.empty() || !ip.parse(ips[0])) throw IoError("cannot resolve " + host_);
    }
    const Bytes secret = bytes(p_.secret), nonce = rnd(16), cid = rnd(8);
    const int pay = maxPayload(ip.v6);
    Ways& w = *ways_;
    w.begin(nowUs());
    const uint64_t t = (uint64_t)time(nullptr);
    Bytes ts; for (int s = 56; s >= 0; s -= 8) ts.push_back((uint8_t)(t >> s));
    Bytes msg = bytes("AJK-auth"); add(msg, nonce); add(msg, ts);
    Bytes tag = hmacSha256(secret, msg); tag.resize(16);
    const Bytes cmd = encodeCommand(2, "0.0.0.0", 0, 0);
    Config cfg;
    const uint32_t kb = (uint32_t)(cfg.firstWindow >> 10);
    Bytes par{1, (uint8_t)(kb >> 24), (uint8_t)(kb >> 16), (uint8_t)(kb >> 8), (uint8_t)kb, 0, 0, 0, 0, (uint8_t)(pay >> 8), (uint8_t)pay, 0, 30, (uint8_t)(cmd.size() >> 8), (uint8_t)cmd.size()};
    add(par, cmd); par.push_back(1); par.push_back((uint8_t)w.spray);
    if (par.size() < (size_t)(BASE - OVERHEAD - 40)) par.resize((size_t)(BASE - OVERHEAD - 40));
    Bytes init = header(cid, PN_INIT, 40 + par.size() + TAG);
    add(init, nonce); add(init, ts); add(init, tag);
    add(init, ChaCha20Poly1305(hkdf32(secret, nonce, "AJK udp init")).seal(0, par.data(), par.size()));
    mask(pad_, init.data(), init.size());

    waitCid_ = cid; waitNonce_ = nonce; answer_.reset();
    int my = epoch_;
    const int64_t t0 = nowUs(); int64_t wait = 250000;
    home_ = localAddrFor(ip, host_);
    openSockets(ip.v6);
    w.forget();
    bool sent = false;
    while (!answer_) {
        if (closed_) throw IoError("closed");
        if (my != epoch_) { my = epoch_; openSockets(ip.v6); }                // the network changed meanwhile
        for (int k = 0; k < Ways::SOCKETS; k++) {                             // several ports at once: some may be closed on the way
            const int way = w.next(nowUs()); auto s = bySlot_.find(way >> 16);
            if (s != bySlot_.end() && s->second->c->sendTo(ip, way & 0xffff, init.data(), init.size())) sent = true;
        }
        for (const int64_t end = nowUs() + wait; !answer_ && my == epoch_ && !closed_;) {
            const int64_t left = end - nowUs(); if (left <= 0) break;
            change_.wait_for(l, us(left));
        }
        if (!answer_ && nowUs() - t0 > CONNECT_US) {
            Ways::strike();
            if (named) doubtHost(host_);                                      // maybe the server moved
            throw IoError(sent ? "Server did not answer in time (UDP port, secret or PC clock?)" : "No network for UDP");
        }
        wait = std::min<int64_t>(1200000, wait * 3 / 2);
    }
    const Answer ans = *answer_; answer_.reset();
    if (!ans.err.empty()) throw IoError(ans.err);
    const Bytes& a = ans.a;
    const size_t name = a.size() > 27 ? a[27] : 0;
    const std::string want = trim(p_.verify);
    if (!want.empty()) {                                                      // the answer is sealed with the client's secret: only the real server can say this
        const std::string says = name && a.size() >= 28 + name ? std::string(a.begin() + 28, a.begin() + 28 + (long)name) : "";
        if (lower(says) != lower(want)) throw IoError("Name verify failed: expected " + want + ", the server says " + (says.empty() ? "nothing" : says));
    }
    auto at = [&](size_t i) { return a.size() > i && a[i] == 1; };
    w.echo = at(28 + name);
    if (!w.echo) w.spray = 0;
    const size_t dir = 30 + name;
    if (w.echo && a.size() >= dir + 4) w.told(r16(&a[dir]), r16(&a[dir + 2])); else w.setDirect(0, 0);
    canLook_ = w.echo && at(dir + 4);
    if (!canLook_) w.look = 0;
    trial_.clear(); looks_.clear();
    const int64_t now = nowUs();
    if (ans.way >= 0) w.proven(ans.way, now);
    Bytes salt = nonce; salt.insert(salt.end(), a.begin() + 1, a.begin() + 17);
    cfg.maxPayload = std::min(maxPayload(ans.from.v6), r16(&a[25]));
    cfg.peerWindow = (int64_t)r32(&a[17]) << 10; cfg.rate = (int64_t)r32(&a[21]) * 1000; cfg.idleUs = IDLE_US; cfg.rttUs = std::min<int64_t>(now - t0, 1000000); cfg.ports = &w;
    auto v = std::make_shared<Live>(cfg, now, cid, obfs_, hkdf32(secret, salt, "AJK udp c2s"), hkdf32(secret, salt, "AJK udp s2c"), ans.from);
    v->s.knows = w.echo; v->s.shortAcks = w.echo && at(29 + name); v->s.hop = w.spray;
    return v;
}

// PN_ACCEPT = nonce8 | AEAD(version, random16, window KB, rate KB/s, max payload ...), PN_REFUSE = nonce8 | AEAD(reason).
void Link::loginAnswer(int64_t pn, const uint8_t* b, size_t n, const NetAddr& from, int way) {
    if (answer_ || n < (size_t)(HDR + 8 + TAG + 1)) return;
    uint64_t c = 0; for (int i = 7; i >= 0; i--) c = c << 8 | b[HDR + i];
    Bytes a;
    if (!ChaCha20Poly1305(hkdf32(bytes(p_.secret), waitNonce_, "AJK udp accept")).open(c, b + HDR + 8, n - HDR - 8, a) || a.empty()) return;      // not from our server
    if (pn == PN_REFUSE) answer_.reset(new Answer{refused(a[0]), {}, from, way});
    else if (a.size() >= 27 && a[0] == 1) answer_.reset(new Answer{"", a, from, way});
    change_.notify_all();
}

// ================================================================================ sockets and threads
Link::PortP Link::openPort(bool v6) {
    std::string err;
    auto c = UdpPort::open(v6, host_, err);
    if (!c) throw IoError(err);
    auto s = std::make_shared<Port>(); s->c = c;
    auto self = shared_from_this();
    std::thread([self, s] { try { self->receive(s); } catch (...) {} }).detach();
    return s;
}
void Link::retire(const PortP& s) {
    old_.push_back({s, nowUs() + 5000000});
    while (old_.size() > 2 * Ways::SOCKETS) dropOld();
}
void Link::dropOld() {
    PortP s = old_.front().s; old_.pop_front();
    s->c->close();
    const int id = s->id.exchange(0);
    bySlot_.erase(id); ways_->dropSlot(id);
}
// All new. Several source ports: each has a buffer of its own and a thread that decrypts.
void Link::openSockets(bool v6) {
    std::vector<PortP> a;
    while (a.size() < Ways::SOCKETS) { try { a.push_back(openPort(v6)); } catch (const IoError&) { if (a.empty()) throw; break; } }      // go on with what there is
    for (auto& s : socks_) retire(s);
    socks_ = a;
    for (size_t k = 0; k < Ways::SOCKETS; k++) if (k < a.size()) name(a[k], (int)k); else ways_->slot[k] = ways_->slot[k % a.size()];
}
// One new source port at a time. The others stay, a network that is full lets only known ones through.
void Link::renewSocket(bool v6) {
    try {
        if (socks_.size() < Ways::SOCKETS) { openSockets(v6); return; }
        const size_t k = (size_t)renewN_++ % socks_.size();
        PortP s = openPort(v6);
        retire(socks_[k]); socks_[k] = s; name(s, (int)k);
    } catch (const IoError&) {}
}
void Link::closeSockets() {
    for (auto& s : socks_) { s->c->close(); s->id = 0; }
    for (auto& o : old_) { o.s->c->close(); o.s->id = 0; }
    socks_.clear(); old_.clear(); bySlot_.clear();
}

void Link::receive(PortP s) {
    netThread();
    constexpr int MOST = 16;                                                  // so many are decrypted before the lock is taken once for all
    struct In { Bytes plain; int64_t pn; int way; size_t size; LookPathP look; };
    std::vector<uint8_t> b(2048); std::vector<In> in; LiveP of; std::unique_ptr<ChaCha20Poly1305> rx;
    for (;;) {
        in.clear();
        for (int i = 0; i < MOST; i++) {
            NetAddr from; int port = 0;
            const long n = s->c->recvFrom(b.data(), b.size(), i ? 0 : 250, from, port);
            if (n < 0) return;
            if (n == 0) break;
            if (n < OVERHEAD) continue;
            const int id = s->id, way = id > 0 ? id << 16 | port : -1;
            uint8_t* d = b.data(); size_t k = (size_t)n;
            LookPathP look = looks_.get(way);
            if (look) {
                const long at = lookStrip(look->look, d, k);
                if (at < 0 || k - (size_t)at < (size_t)OVERHEAD) continue;
                d += at; k -= (size_t)at;
            }
            mask(pad_, d, k);
            const int64_t pn = r32(d + 8);
            if (pn > PN_MAX) { Guard g(m_); special(d, k, pn, from, way); continue; }
            if (!of || memcmp(d, of->cid.data(), 8) != 0) {
                LiveP v; { Guard g(m_); v = live_; }
                if (!v || memcmp(d, v->cid.data(), 8) != 0) continue;
                if (!in.empty()) break;                                       // of another session: those first
                of = v; rx.reset(new ChaCha20Poly1305(v->rxKey));
            }
            In x; x.pn = pn; x.way = way; x.size = k; x.look = look;
            if (rx->open((uint64_t)pn, d + HDR, k - HDR, x.plain)) in.push_back(std::move(x));      // otherwise not genuine
        }
        if (in.empty()) continue;
        Guard g(m_);
        if (of != live_) { of.reset(); continue; }
        const int64_t now = nowUs();
        for (auto& x : in) {
            if (!of->s.onPacket(now, x.pn, x.plain.data(), x.plain.size())) continue;
            if (x.look) x.look->heard++;
            ways_->heard(x.way, (int)x.size + 28, now);
            if (ways_->spray > 0 && of->s.gave) ways_->gave(now);
        }
        pump(now);
    }
}

// Login answers and "I do not know you". Lock held.
void Link::special(const uint8_t* b, size_t n, int64_t pn, const NetAddr& from, int way) {
    if (waitCid_.size() == 8 && memcmp(b, waitCid_.data(), 8) == 0 && (pn == PN_ACCEPT || pn == PN_REFUSE)) { loginAnswer(pn, b, n, from, way); return; }
    if (!live_ || memcmp(b, live_->cid.data(), 8) != 0) return;
    if (pn == PN_ACCEPT) { if (way >= 0) ways_->proven(way, nowUs()); return; }        // the same answer over another way: that one works too
    if (pn == PN_RESET && n == 36) {                                          // the server was restarted
        Bytes m = bytes("AJK-rst"); add(m, live_->cid); m.insert(m.end(), b + 12, b + 20);
        const Bytes t = hmacSha256(obfs_, m);
        if (memcmp(t.data(), b + 20, 16) == 0) { live_->s.end(0); wake(); }
    }
}

// Sends whatever may go now and sets the alarm. Lock held.
void Link::pump(int64_t now) {
    LiveP v = live_; if (!v) return;
    Session& s = v->s; Ways& w = *ways_;
    if (s.hopAsked >= 0) {
        const bool was = w.spray > 0;
        if (w.asked(s.hopAsked, now)) {
            s.hop = w.spray;
            if (!was && trial_.empty()) { w.trialAt = now + std::min<int64_t>(600000000, (int64_t)700000 << std::min(10, 2 * w.alarms)); w.alarms++; }      // soon, when queues are empty again: is it true?
        }
        s.hopAsked = -1;
    }
    bool busy = false;
    for (Bytes d = s.poll(now); !d.empty(); d = s.poll(now)) { busy = true; send(*v, std::move(d), w.next(now), now); }
    if (s.dead >= 0) { wake(); return; }
    tryLooks(*v, now);
    w.rtt = s.srtt;
    if (s.kept) {
        s.kept = false; w.rest();
        if (w.spray > 0) for (int i = 0; i < 3; i++) send(*v, s.test(now), w.next(now), now);
        else { const auto ways = w.good; for (auto& x : ways) send(*v, s.test(now), x->id, now); }
    }
    for (int k = 0; busy && k < 8; k++) { const int way = w.test(now); if (way < 0) break; send(*v, s.test(now), way, now); }
    if (w.exhausted && now > renewedAt_ + 400000) { renewedAt_ = now; renewSocket(v->ip.v6); }      // small port range: another port of ours makes new ways
    if (w.spray > 0) {
        if (s.pool >= 0) { w.left(s.pool, now); s.pool = -1; }
        const bool asks = s.asks; s.asks = false;
        for (int i = w.lack(asks, s.lastRx, now); i > 0; i--) send(*v, s.way(now), w.next(now), now);
    }
    if (s.nextTimeout(now) < armed_) wake();
}

void Link::send(Live& v, Bytes d, int way, int64_t now) {
    v.s.sentTo(way);
    ways_->sentOn(way, (int)d.size() + 28, now);
    out(v, std::move(d), way, ways_->path(way));
}
void Link::out(Live& v, Bytes d, int way, const LookPathP& x) {
    auto s = bySlot_.find(way >> 16);
    if (s == bySlot_.end()) return;
    const int port = way & 0xffff;
    if (x && x->look != LOOK_NONE) {
        if (!x->greeted) { x->greeted = true; Bytes h = x->hello(); if (!h.empty()) put({s->second->c, v.ip, port, std::move(h)}); }
        d = x->wrap(d);
    }
    put({s->second->c, v.ip, port, std::move(d)});
}
// A write can wait for a while; it must not hold up what comes in. Full = dropped, like in any network queue.
void Link::put(Out&& o) {
    if (!outq_) return;
    bool first;
    { std::lock_guard<std::mutex> g(outq_->m); if (outq_->q.size() >= OUT_QUEUE) return; first = outq_->q.empty(); outq_->q.push_back(std::move(o)); }
    if (first) outq_->cv.notify_one();
}
void Link::sender(std::shared_ptr<Queue> q) {
    netThread();
    std::deque<Out> now;
    for (;;) {
        {
            std::unique_lock<std::mutex> g(q->m);
            q->cv.wait(g, [&] { return q->over || !q->q.empty(); });
            if (q->q.empty()) return;                                         // over, and everything is out
            now.swap(q->q);
        }
        for (auto& o : now) o.c->sendTo(o.to, o.port, o.d.data(), o.d.size());
        now.clear();
    }
}

// Lives as long as a session does.
void Link::tick() {
    Fine fine;
    netThread();
    Guard g(m_);
    auto q = outq_;
    std::thread([q] { sender(q); }).detach();
    pump(nowUs());
    LiveP last;
    while (!closed_ && live_ && live_->s.dead < 0) {
        LiveP v = last = live_;
        const int64_t now = nowUs();
        while (!old_.empty() && old_.front().at <= now) dropOld();
        const int64_t silent = v->s.silentFor(now);
        if (!silent) nudgeAt_ = anewAt_ = 0;
        // Nothing comes back: another source port and other server ports often get through where the old ones do not
        const int64_t most = std::max<int64_t>(1200000, std::min<int64_t>(2500000, 6 * v->s.srtt));
        if (silent > 0 && !anewAt_) anewAt_ = now - silent + std::max<int64_t>(IDLE_US, std::min<int64_t>(8000000, 4 * v->s.srtt));
        if (silent > 0 && now >= anewAt_) { anewAt_ = now + 3500000; nudgeAt_ = now + 2000000; anew(*v, now); }
        else if (silent > most && now >= nudgeAt_) {
            nudgeAt_ = now + std::min<int64_t>(8000000, most + silent / 2);
            ways_->forget(); renewSocket(v->ip.v6); v->s.ask();
        }
        wake_ = false;
        pump(now);
        if (v->s.dead >= 0) break;
        int64_t t = v->s.nextTimeout(nowUs());
        if (silent > 0 || v->s.silentFor(now) > 0) t = std::min(t, now + 200000);
        if (!trial_.empty()) t = std::min(t, trialNext_);
        if (!old_.empty()) t = std::min(t, old_.front().at);
        armed_ = t;
        const int64_t d = t - nowUs();
        if (d > 0) wakeCv_.wait_for(g, us(std::max<int64_t>(200, d)), [&] { return wake_; });
        armed_ = 0;
    }
    if (live_ && live_->s.dead >= 0) last = live_;
    { std::lock_guard<std::mutex> x(q->m); q->over = true; }
    q->cv.notify_all();
    outq_ = nullptr; ticking_ = false; armed_ = 0;
    if (last) {
        ways_->over(last->s.silentEnd, nowUs());
        if (last->s.silentEnd && onQuiet_ && !closed_) onQuiet_();
    }
    if (!connecting_ && (closed_ || !live_ || live_->s.dead >= 0)) closeSockets();
}

// Some seconds without any answer: what a new login would change (all sockets, the manner the ports are used) changes, but the session and
// with it every connection of the apps stays. Lock held.
void Link::anew(Live& v, int64_t now) {
    Ways& w = *ways_;
    w.over(true, now);
    dropTrial();
    w.forget();
    try { openSockets(v.ip.v6); } catch (const IoError&) {}                   // no network right now: the old ones stay
    w.begin(now);
    if (!w.echo) w.spray = 0;
    if (!canLook_) w.look = 0;
    v.s.hop = w.spray;
    v.s.ask(2 * Ways::SOCKETS);
}

void Link::moved() {
    Guard g(m_);
    epoch_++; change_.notify_all();
    LiveP v = live_;
    if (!v || v->s.dead >= 0) return;
    const int64_t now = nowUs();
    const std::string ip = localAddrFor(v->ip, host_);
    const bool other = ip != home_;
    home_ = ip;
    if (now - resetAt_ > 40000000 || other) resets_ = 0;
    if (now - resetAt_ > 1500000) resets_++;                                  // several events of one change count once
    resetAt_ = now;
    const bool unheard = v->s.lastRx < movedAt_;
    // Asked before and nothing came, or the internet check fails again and again although packets come: log in anew
    if ((unheard && now - movedAt_ > 2500000) || resets_ > 3) { resets_ = 0; v->s.end(0); wake(); return; }
    if (!unheard) movedAt_ = now;
    nudgeAt_ = now + 2500000;
    ways_->forget();
    try { openSockets(v->ip.v6); } catch (const IoError&) {}                  // a "change" that is none throws away nothing that was learned
    if (other) { ways_->elsewhere(now); v->s.moved(now); } else v->s.ask();
    pump(now);
}

// Ends the session; the next connection logs in again. Lock held.
void Link::hangUp() {
    LiveP v = live_;
    if (!v || v->s.dead >= 0) return;
    v->s.close(0);
    const Bytes bye = v->s.poll(nowUs());                                     // the server frees the session at once
    v->s.end(0);
    const int way = ways_->next(nowUs()); auto s = bySlot_.find(way >> 16);
    if (!bye.empty() && s != bySlot_.end()) s->second->c->sendTo(v->ip, way & 0xffff, bye.data(), bye.size());
    wake();
}
void Link::close() {
    Guard g(m_);
    if (closed_) return;
    hangUp();
    closed_ = true; onQuiet_ = nullptr;
    change_.notify_all(); wake();
    if (!ticking_ && !connecting_) closeSockets();
}
long Link::rttMs() { Guard g(m_); return live_ ? (long)std::max<int64_t>(1, (live_->s.minRtt + 500) / 1000) : -1; }
std::string Link::state() {
    Guard g(m_);
    if (!live_) return "no session";
    return "rtt " + std::to_string(live_->s.minRtt / 1000) + " ms, spray " + std::to_string(ways_->spray) + ", look " + LOOK_NAME[ways_->look] + ", ways " + std::to_string(ways_->good.size())
        + ", budget " + std::to_string(ways_->budget >> 10) + " KB, rolled " + std::to_string(ways_->rolled) + ", streams " + std::to_string(live_->s.streams());
}

// ================================================================================ looks
// Right after the first login on a network: do plain ways last, or does the network end them after a few packets? Small questions on two of
// them for a third of a second. If they get no answers, each look gets two ways; the one that is answered best is used from then on. When the
// server says that ways end early, plain ones are checked with many full packets: a full queue looks the same to it.
void Link::tryLooks(Live& v, int64_t now) {
    Ways& w = *ways_;
    if (trial_.empty()) {
        if (!canLook_ || now < w.trialAt || (w.spray == 0 && Ways::lookKnown())) return;
        w.trialAt = now + 60000000;
        trialAll_ = false; trialBig_ = w.spray > 0;
        addTrial(LOOK_NONE);
        trialNext_ = now;
    }
    if (now < trialNext_) return;
    const bool big = trialBig_ && !trialAll_;
    const int64_t step = big ? 20000 : 60000; const int tries = big ? BIG_TRIES : ASK_TRIES, enough = big ? BIG_ENOUGH : ENOUGH;
    const int trip = (int)(w.rtt / step) + 2;
    trialNext_ = now + step;
    bool over = true; int plain = 0, best = 0, most = 0, sent = 0;
    for (auto& t : trial_) {
        const int n = t.n++;
        if (n < tries) { over = false; out(v, v.s.probe(now, big ? 1100 : n % 3 == 2 ? 900 : 120), t.way, t.x); }
        else if (n < tries + 3 + trip) over = false;                          // the last answers are on the way
        if (t.x->look == LOOK_NONE) { plain = std::max(plain, t.x->heard); if (!trialAll_) sent = n; }
        else { sent = n; if (t.x->heard > most) { most = t.x->heard; best = t.x->look; } }
    }
    const bool fine = plain >= enough;
    if (big && !fine) {
        if (!over && sent - trip - plain <= BIG_TRIES - BIG_ENOUGH) return;
        if (plain >= ENOUGH || now < w.looksAt) {
            // some get through and then no more: it is about the amount, that is not a matter of looks. Or the looks were tried a while ago
            dropTrial();
            w.trialAt = now + std::min<int64_t>(600000000, (int64_t)2000000 << std::min(10, 2 * w.checks)); w.checks++;
            return;
        }
    }
    if (!fine && !trialAll_ && (big || sent >= ENOUGH - 1 + trip)) { trialAll_ = true; for (int k = LOOK_NONE + 1; k < LOOK_COUNT; k++) addTrial(k); return; }
    // with the first good one, wait a moment: another may be better
    if (!fine && !over && !(most >= ENOUGH && sent >= ENOUGH + 1 + trip)) return;
    std::string b;
    for (auto& t : trial_) b += (b.empty() ? "" : " ") + std::string(LOOK_NAME[t.x->look]) + ":" + std::to_string(t.way & 0xffff) + "=" + std::to_string(t.x->heard);
    b += " of " + std::to_string(sent);
    const std::vector<Trial> tried = trial_;
    dropTrial();
    // the ways that have just been proven carry on at once: finding others first could take seconds without any traffic
    auto adopt = [&](int k) {
        w.adopt(k, now); v.s.hop = 0;
        for (auto& t : tried) if (t.x->look == k && t.x->heard >= ENOUGH) { if (k != LOOK_NONE) looks_.put(t.way, t.x); w.seed(t.way, now); }
    };
    if (plain + most > 0) w.looksAt = now + 600000000;
    if (fine) {
        w.lookFine(now);
        if (w.spray > 0 && !big) w.trialAt = now + 700000;                    // small packets on a quiet line prove little
        else if (w.spray > 0) { adopt(LOOK_NONE); w.noSpray = now + 10000000; }      // that was a full queue somewhere (a fast start), not the network's rule
    } else if (most >= ENOUGH) { b += std::string(" -> ") + LOOK_NAME[best]; adopt(best); }
    else {
        // none does: a new way for every packet, without waiting for the server to see it. Nothing at all came back = a dead spot
        w.trialAt = now + std::min<int64_t>(600000000, (int64_t)30000000 << std::min(5, w.checks)); w.checks++;
        if (plain + most == 0) w.trialAt = now + 5000000;
        else if (w.spray == 0) { w.many(std::max(1, std::min(2, plain)), now); v.s.hop = w.spray; }
    }
    for (int i = 0; i < 4; i++) send(v, v.s.note(now, b), w.next(now), now);
    if (w.look > 0 || w.spray > 0) v.s.ask();                                 // what was lost meanwhile goes again at once
}

void Link::addTrial(int k) {
    static const int USUAL[LOOK_COUNT] = {443, 443, 3478, 443, 3478};
    for (int i = 0; i < 2; i++) {
        const int port = i == 0 && ways_->has(USUAL[k]) ? USUAL[k] : ways_->any(), way = ways_->slot[(k + i) % Ways::SOCKETS] << 16 | port;
        if (looks_.get(way)) continue;
        auto x = std::make_shared<LookPath>(k);
        looks_.put(way, x);
        trial_.push_back({way, 0, x});
    }
}

}  // namespace udp
}  // namespace ajk
