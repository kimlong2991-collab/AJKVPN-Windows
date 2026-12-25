#include "dnsproxy.h"
#include <algorithm>
#include <chrono>
#include <cstring>
#include <thread>

namespace ajk {
namespace {
int64_t nowMs() { return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count(); }
int u16(const Bytes& b, size_t i) { return b[i] << 8 | b[i + 1]; }
uint32_t u32(const Bytes& b, size_t i) { return (uint32_t)b[i] << 24 | (uint32_t)b[i + 1] << 16 | (uint32_t)b[i + 2] << 8 | b[i + 3]; }

// end of the question section, 0 = not a plain query with one question
size_t questionEnd(const Bytes& q) {
    if (q.size() < 17 || (q[2] & 0x80) || (q[2] >> 3 & 15) || u16(q, 4) != 1) return 0;
    size_t i = 12;
    while (i < q.size() && q[i]) { if (q[i] & 0xC0) return 0; i += 1 + q[i]; }
    return i + 5 <= q.size() ? i + 5 : 0;
}
size_t skipName(const Bytes& b, size_t i) {
    while (i < b.size()) { if (!b[i]) return i + 1; if ((b[i] & 0xC0) == 0xC0) return i + 2; i += 1 + b[i]; }
    return b.size() + 1;
}
// every record: fn(offset of the TTL, section 0 answer / 1 authority / 2 additional, type). false = malformed
template <class F> bool records(const Bytes& r, F fn) {
    size_t i = 12;
    for (int n = u16(r, 4); n > 0; n--) { i = skipName(r, i) + 4; if (i > r.size()) return false; }
    for (int s = 0; s < 3; s++) for (int n = u16(r, 6 + 2 * (size_t)s); n > 0; n--) {
        i = skipName(r, i);
        if (i + 10 > r.size()) return false;
        fn(i + 4, s, u16(r, i));
        i += 10 + (size_t)u16(r, i + 8);
        if (i > r.size()) return false;
    }
    return true;
}
const char* const kResolvers[2] = {"1.1.1.1", "8.8.8.8"};
const int64_t PENDING = 8000, HEDGE = 700, AGAIN = 1200, DEAD = 2500, TCP_AFTER = 3500, STALE = 10 * 60 * 1000;
}  // namespace

namespace { Bytes tiny() { uint8_t r[2]; randomBytes(r, 2); return Bytes{r[0], r[1], 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1}; } }    // ". NS"

std::shared_ptr<DnsProxy> DnsProxy::make(ClientOf c) {
    std::shared_ptr<DnsProxy> d(new DnsProxy(std::move(c)));
    std::thread([d] { d->loop(); }).detach();
    return d;
}

void DnsProxy::stop() {
    TunnelPtr a, b;
    { std::lock_guard<std::mutex> l(m_); stopped_ = true; a = ch_[0].t; b = ch_[1].t; ch_[0].t.reset(); ch_[1].t.reset(); asks_.clear(); byKey_.clear(); }
    cv_.notify_all();
    if (a) a->close();
    if (b) b->close();
}

void DnsProxy::warm() {
    std::lock_guard<std::mutex> l(m_);
    if (stopped_) return;
    for (int i = 0; i < 2; i++) sendOn(i, tiny());
}

void DnsProxy::reset(bool) {
    std::lock_guard<std::mutex> l(m_);
    if (stopped_) return;
    failed_ = 0;
    for (int i = 0; i < 2; i++) { dropChan(i); ch_[i].failedAt = 0; sendOn(i, tiny()); }
    for (auto& a : asks_) { a.second->sentAt = nowMs(); a.second->hedged = a.second->again = false; sendOn(0, a.second->q); }
}

void DnsProxy::dropChan(int i) {
    Chan& c = ch_[i];
    c.gen++; c.opening = false; c.out.clear();
    if (c.t) { auto t = std::move(c.t); c.t.reset(); std::thread([t] { t->close(); }).detach(); }
}

void DnsProxy::sendOn(int i, Bytes q) {
    Chan& c = ch_[i];
    if (!q.empty()) c.lastTx = nowMs();
    if (!c.t) {
        if (!q.empty()) { if (c.out.size() >= 256) c.out.pop_front(); c.out.push_back(std::move(q)); }
        if (c.opening || nowMs() - c.failedAt < 1000) return;
        c.opening = true; c.openAt = nowMs();
        const int gen = c.gen; auto self = shared_from_this();
        std::thread([self, i, gen] { self->openChan(i, gen); }).detach();
        return;
    }
    if (q.empty()) return;
    c.out.push_back(std::move(q));
    cv_.notify_all();
}

// Opens a resolver's tunnel, then this thread sends and a second one receives until it ends.
void DnsProxy::openChan(int i, int gen) {
    TunnelPtr t;
    try { auto c = client_(); if (c) t = c->openUdp(kResolvers[i], 53); } catch (...) {}
    {
        std::lock_guard<std::mutex> l(m_);
        Chan& c = ch_[i];
        if (stopped_ || c.gen != gen) { if (t) std::thread([t] { t->close(); }).detach(); return; }
        c.opening = false;
        if (!t) { c.failedAt = nowMs(); return; }                    // loop() goes over TCP / opens it again
        c.t = t; c.failedAt = 0; c.lastRx = nowMs();
    }
    auto self = shared_from_this();
    std::thread([self, i, gen, t] {
        try {
            Bytes in;
            while (t->recv(in)) {
                { std::lock_guard<std::mutex> l(self->m_); if (self->ch_[i].gen != gen) break; self->ch_[i].lastRx = nowMs(); }
                self->failed_ = 0; self->down_ += in.size();
                self->answer(in, false);
            }
        } catch (...) {}
        std::lock_guard<std::mutex> l(self->m_);
        if (self->ch_[i].gen == gen) self->dropChan(i);
        self->cv_.notify_all();
    }).detach();
    try {
        while (true) {
            Bytes q;
            {
                std::unique_lock<std::mutex> l(m_);
                cv_.wait(l, [&] { return stopped_ || ch_[i].gen != gen || !ch_[i].out.empty(); });
                if (stopped_ || ch_[i].gen != gen) break;
                q = std::move(ch_[i].out.front()); ch_[i].out.pop_front();
            }
            t->send(q.data(), q.size()); up_ += q.size();
        }
    } catch (...) { std::lock_guard<std::mutex> l(m_); if (ch_[i].gen == gen) dropChan(i); }
    t->close();
}

void DnsProxy::query(const Bytes& q, Reply r) {
    const size_t end = questionEnd(q);
    if (!end) return;
    const int type = u16(q, end - 4);
    // AAAA: the tunnel is IPv4 only. HTTPS / SVCB (65 / 64): they tell browsers to try QUIC first, which the tunnel refuses.
    // "No such record" at once: apps go to IPv4 and TCP without waiting.
    if (type == 28 || type == 64 || type == 65) {
        Bytes a(q.begin(), q.begin() + (long)end);
        a[2] = (uint8_t)(0x80 | (q[2] & 1)); a[3] = 0x80;
        for (int i = 6; i < 12; i++) a[i] = 0;
        r(a); return;
    }
    std::string key((const char*)q.data() + 12, end - 12);
    for (size_t i = 0; i + 4 < key.size(); i++) if (key[i] >= 'A' && key[i] <= 'Z') key[i] = (char)(key[i] + 32);
    key += u16(q, 10) ? 'e' : 'n';                                   // with / without EDNS
    const int64_t now = nowMs();
    Bytes hit;
    {
        std::lock_guard<std::mutex> l(m_);
        if (stopped_) return;
        lastAsk_ = now;
        auto it = cache_.find(key);
        bool fresh = false;
        if (it != cache_.end()) {
            Hit& h = it->second;
            if (now < h.stale) {
                hit = h.r; fresh = now < h.expire;
                const uint32_t left = fresh ? (uint32_t)std::max<int64_t>(1, (h.expire - now) / 1000) : 5;
                records(h.r, [&](size_t o, int, int t) { if (t != 41) { uint32_t v = std::min(left, std::max(1u, u32(h.r, o))); hit[o] = (uint8_t)(v >> 24); hit[o + 1] = (uint8_t)(v >> 16); hit[o + 2] = (uint8_t)(v >> 8); hit[o + 3] = (uint8_t)v; } });
                hit[0] = q[0]; hit[1] = q[1]; hit[2] = (uint8_t)((hit[2] & 0xFE) | (q[2] & 1));
                std::copy(q.begin() + 12, q.begin() + (long)end, hit.begin() + 12);       // this client's upper / lower case
            } else cache_.erase(it);
        }
        if (!fresh) {                                                // ask (an old entry is answered at once and renewed behind it)
            auto k = byKey_.find(key);
            if (k != byKey_.end()) { if (hit.empty()) { auto& w = asks_[k->second]->who; if (w.size() < 64) w.push_back({q[0], q[1], r}); } }
            else if (asks_.size() < 1024) {
                uint8_t rnd[2]; uint16_t id;
                do { randomBytes(rnd, 2); id = (uint16_t)(rnd[0] << 8 | rnd[1]); } while (asks_.count(id));
                auto a = std::make_shared<Ask>();
                a->q = q; a->q[0] = rnd[0]; a->q[1] = rnd[1]; a->key = key; a->at = a->sentAt = now;
                if (hit.empty()) a->who.push_back({q[0], q[1], r});
                asks_[id] = a; byKey_[key] = id;
                if (ch_[0].failedAt && now - ch_[0].failedAt < 60000) {                       // this server carries no UDP
                    a->tcp = true; auto self = shared_from_this(); Bytes tq = a->q;
                    std::thread([self, id, tq] { self->overTcp(id, tq); }).detach();
                } else sendOn(0, a->q);
            }
        }
    }
    if (!hit.empty()) r(hit);
}

void DnsProxy::answer(const Bytes& r, bool viaTcp) {
    if (r.size() < 12 || !(r[2] & 0x80)) return;
    if (viaTcp) { down_ += r.size(); failed_ = 0; }
    std::vector<Waiter> who;
    const uint16_t id = (uint16_t)u16(r, 0);
    {
        std::lock_guard<std::mutex> l(m_);
        auto it = asks_.find(id);
        if (it == asks_.end()) return;
        std::shared_ptr<Ask> a = it->second;
        const size_t end = questionEnd(a->q);
        if (r.size() < end) return;
        for (size_t i = 12; i < end; i++) if ((r[i] | 32) != (a->q[i] | 32)) return;           // another question
        if ((r[2] & 2) && !viaTcp) {                                 // cut off: the whole answer over TCP
            if (!a->tcp) { a->tcp = true; auto self = shared_from_this(); Bytes q = a->q; std::thread([self, id, q] { self->overTcp(id, q); }).detach(); }
            return;
        }
        const int rcode = r[3] & 15;
        if (rcode == 0 || rcode == 3) {
            uint32_t pos = 0xffffffff, neg = 0xffffffff;
            const bool ok = records(r, [&](size_t o, int s, int t) { if (t == 41) return; uint32_t v = u32(r, o); if (s == 0) pos = std::min(pos, v); else if (s == 1) neg = std::min(neg, v); });
            if (ok) {
                const bool yes = rcode == 0 && u16(r, 6) > 0;
                const int64_t ttl = yes ? std::min<int64_t>(1800, std::max<int64_t>(20, pos)) : std::min<int64_t>(60, std::max<int64_t>(10, neg));
                if (cache_.size() > 4096) cache_.clear();
                const int64_t now = nowMs();
                cache_[a->key] = {r, now, now + ttl * 1000, now + ttl * 1000 + (yes ? STALE : 0)};
            }
        }
        who.swap(a->who);
        byKey_.erase(a->key); asks_.erase(it);
    }
    for (auto& w : who) { Bytes o = r; o[0] = w.id0; o[1] = w.id1; w.r(o); }
}

// A server that carries no UDP (SOCKS5), a cut answer, or UDP that does not get through.
void DnsProxy::overTcp(uint16_t, Bytes q) {
    for (const char* ip : {"1.1.1.1", "8.8.8.8"}) {
        try {
            auto c = client_(); if (!c) return;
            TunnelPtr t = c->openTcp(ip, 53);
            auto done = std::make_shared<std::atomic<bool>>(false);
            std::thread([t, done] { for (int i = 0; i < 40 && !*done; i++) std::this_thread::sleep_for(std::chrono::milliseconds(100)); if (!*done) t->close(); }).detach();
            Bytes f{(uint8_t)(q.size() >> 8), (uint8_t)q.size()}, buf, b; f.insert(f.end(), q.begin(), q.end());
            bool good = false;
            try {
                t->send(f.data(), f.size()); up_ += f.size();
                while (t->recv(b)) {
                    buf.insert(buf.end(), b.begin(), b.end());
                    if (buf.size() >= 2 && buf.size() >= 2 + (size_t)u16(buf, 0)) { buf = Bytes(buf.begin() + 2, buf.begin() + 2 + u16(buf, 0)); good = buf.size() >= 12; break; }
                }
            } catch (...) {}
            *done = true; t->close();
            if (good) { answer(buf, true); return; }
        } catch (...) {}
    }
}

// Every 200 ms: ask the other resolver, ask again, replace a dead tunnel, keep the open ones alive.
void DnsProxy::loop() {
    auto self = shared_from_this();
    std::unique_lock<std::mutex> l(m_);
    while (!stopped_) {
        l.unlock(); std::this_thread::sleep_for(std::chrono::milliseconds(200)); l.lock();
        if (stopped_) break;
        l.unlock(); auto cl = client_(); l.lock();
        if (stopped_) break;
        const int64_t openMax = cl && (cl->profile().isDnsLike() || cl->profile().isVayDns()) ? 20000 : 6000, now = nowMs();
        bool dead[2] = {false, false};
        for (auto it = asks_.begin(); it != asks_.end();) {
            Ask& a = *it->second; const int64_t age = now - a.sentAt;
            if (now - a.at > PENDING) { if (!a.who.empty()) failed_++; byKey_.erase(a.key); it = asks_.erase(it); continue; }
            if (!a.hedged && age >= HEDGE) { a.hedged = true; sendOn(1, a.q); }
            if (!a.again && age >= AGAIN) { a.again = true; sendOn(0, a.q); }
            if (!a.tcp && (now - a.at >= TCP_AFTER || ch_[0].failedAt)) {
                a.tcp = true; const uint16_t id = it->first; Bytes q = a.q;
                std::thread([self, id, q] { self->overTcp(id, q); }).detach();
            }
            if (age >= DEAD && a.resets < 2) for (int i = 0; i < 2; i++) if (ch_[i].t && ch_[i].lastRx < a.sentAt) { dead[i] = true; a.resets++; }
            ++it;
        }
        for (int i = 0; i < 2; i++) {
            Chan& c = ch_[i];
            // A server or network that swallows everything: the opening tunnel hangs, and all lookups waited for it until it gave up.
            if (c.opening && now - c.openAt > openMax) dead[i] = true;
            if (dead[i]) {                                           // nothing came back on it at all: a new tunnel, the questions again
                dropChan(i);
                for (auto& a : asks_) sendOn(i, a.second->q);
            } else if (c.t && c.out.empty() && now - std::max(c.lastRx, c.lastTx) >= (now - lastAsk_ < 90000 ? 12000 : 25000)) {
                sendOn(i, tiny());                                   // the server and the network keep it open, a dead one shows
            } else if (c.t && c.lastTx > c.lastRx && now - c.lastTx >= DEAD + 1500) {
                dropChan(i);                                         // that question was not answered either: opened again now
                if (now - lastAsk_ < 90000) sendOn(i, Bytes());
            }
        }
    }
}

}  // namespace ajk
