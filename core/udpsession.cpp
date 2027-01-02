#include "udpsession.h"
#include <algorithm>
#include <cmath>
#include <cstring>

namespace ajk {
namespace udp {
namespace {
enum { F_PAD, F_PING, F_ACK, F_DATA, F_FIN, F_MAX, F_RESET, F_DGRAM, F_DCLOSE, F_CLOSE, F_TEST, F_HOP, F_ECHO, F_WAY, F_POOL, F_ACKS, F_PROBE, F_NOTE };
constexpr int DG_ADDR = 1, DG_FRAG = 2, MAX_RANGES = 32, ACK_EVERY = 8;
constexpr int64_t ACK_DATA_US = 2000, ACK_DGRAM_US = 20000, BURST_US = 2000, HOT = 64 * 1024, MIN_CWND = 8 * 1452;
constexpr int64_t OUT_MOST = 8 << 20, OUT_TOTAL = 64 << 20, OUT_LEAST = 256 << 10;     // unsent + unconfirmed bytes of one upload / of all
constexpr size_t FLOW_BUF = 512 << 10;
const int STEPS[] = {1200, 1252, 1322, 1372, 1392, 1432, 1472};
constexpr int NSTEPS = 7;
size_t dgramLen(size_t len, const Flow& f, int cnt) { return 10 + len + (f.known ? 0 : f.host.size() + 3) + (cnt > 0 ? 2 : 0); }
}  // namespace

// ================================================================================ streams' buffers
void Stream::put(const uint8_t* d, size_t k) {
    if (n + k > ring.size()) {
        size_t c = std::max<size_t>(4096, ring.size());
        while (c < n + k) c *= 2;
        std::vector<uint8_t> r(c);
        copyOut(0, r.data(), n);
        ring.swap(r); head = 0;
    }
    const size_t at = (head + n) & (ring.size() - 1), first = std::min(k, ring.size() - at);
    memcpy(ring.data() + at, d, first);
    if (first < k) memcpy(ring.data(), d + first, k - first);
    n += k;
}
void Stream::copyOut(size_t from, uint8_t* to, size_t k) const {
    if (!k) return;
    const size_t at = (head + from) & (ring.size() - 1), first = std::min(k, ring.size() - at);
    memcpy(to, ring.data() + at, first);
    if (first < k) memcpy(to + first, ring.data(), k - first);
}
void Stream::drop(size_t k) {
    k = std::min(k, n);
    if (!k) return;
    head = (head + k) & (ring.size() - 1); n -= k;
    if (n == 0) { head = 0; if (ring.size() > 65536) std::vector<uint8_t>().swap(ring); }      // an upload is over: hand the memory back
}
bool Stream::has(int64_t a, int64_t b) const { auto i = acked.upper_bound(a); return i != acked.begin() && (--i)->second >= b; }

// ================================================================================ session
Session::Session(const Config& cfg, int64_t now, const Bytes& cid, const Bytes& mk, const Bytes& txKey) : cfg_(cfg), cid_(cid), tx_(txKey), sent_(1024) {
    maskKey(mk, mask_);
    const int64_t rtt = std::max<int64_t>(1000, std::min<int64_t>(1000000, cfg.rttUs));
    srtt = latest_ = minRtt = low_ = lowBefore_ = rtt; lowAt_ = now; rttvar_ = rtt / 4;
    largestAt_ = lastRx = lastEl_ = minRttAt_ = deliveredAt_ = firstAt_ = cycleAt_ = gameT_ = now;
    mss_ = std::min(BASE, cfg.maxPayload); stepAt_ = now + rtt;
    out_.reserve(2048);
}

// ================================================================================ packets in
bool Session::onPacket(int64_t now, int64_t pn, const uint8_t* b, size_t n) {
    if (dead >= 0 || pn == 0 || pn > PN_MAX || pn <= floor_) return false;
    for (const Range& r : ranges_) { if (pn > r.a) break; if (pn >= r.b) return false; }
    if (pn > (ranges_.empty() ? floor_ : ranges_[0].a)) largestAt_ = now;
    noteIn(pn);
    lastRx = now;
    int64_t delay = frames(now, b, n);
    gave = delay != NEVER;
    if (gave) {
        heard_ = true; pending_++;
        // with a new way for every packet much is lost and an ACK is large: fewer, for more packets
        const bool s = spraying(); if (s) delay *= 2;
        if (pending_ >= (s ? 2 * ACK_EVERY : ACK_EVERY)) delay = 0;
        ackDue_ = std::min(ackDue_, now + delay);
    }
    return true;
}

void Session::noteIn(int64_t pn) {
    auto& r = ranges_;
    size_t i = 0; while (i < r.size() && r[i].b > pn) i++;
    const bool up = i > 0 && r[i - 1].b == pn + 1, down = i < r.size() && r[i].a + 1 == pn;
    if (up && down) { r[i - 1].b = r[i].b; r.erase(r.begin() + (long)i); }
    else if (up) r[i - 1].b = pn;
    else if (down) r[i].a = pn;
    else r.insert(r.begin() + (long)i, Range{pn, pn});
    while (r.size() > 256) { floor_ = std::max(floor_, r.back().a); r.pop_back(); }
}

// Returns how long the ACK may wait; NEVER = none is wanted.
int64_t Session::frames(int64_t now, const uint8_t* b, size_t n) {
    int64_t want = NEVER;
    const uint8_t* e = b + n;
    while (b < e) {
        const int t = *b++;
        size_t need = 0;
        switch (t) {
            case F_POOL: case F_PROBE: need = 2; break;
            case F_HOP: need = 1; break;
            case F_ACK: case F_DGRAM: need = 7; break;
            case F_DATA: case F_FIN: need = 14; break;
            case F_MAX: need = 12; break;
            case F_RESET: case F_DCLOSE: need = 4; break;
            default: break;
        }
        if ((size_t)(e - b) < need) return std::min(want, ACK_DATA_US);
        switch (t) {
            case F_PAD: return want;
            case F_ECHO: break;
            case F_PROBE: { const size_t k = 2 + (size_t)r16(b); if (k > (size_t)(e - b)) return want; b += k; break; }
            case F_POOL: pool = r16(b); b += 2; break;
            case F_HOP: hopAsked = *b++; break;
            case F_TEST: case F_PING: want = std::min(want, ACK_DATA_US); break;
            case F_ACK: {
                const int64_t delay = (int64_t)r16(b + 4) * 100; const size_t k = b[6]; b += 7;
                if ((size_t)(e - b) < 8 * k) return std::min(want, ACK_DATA_US);
                onAck(now, delay, b, k); b += 8 * k; break;
            }
            case F_DATA: case F_FIN: {
                const uint32_t id = r32(b); const int64_t off = r64(b + 4); const size_t k = (size_t)r16(b + 12); b += 14;
                if (k > (size_t)(e - b)) return want;
                want = ACK_DATA_US; onData(id, off, b, k, t == F_FIN); b += k; break;
            }
            case F_MAX: {
                want = ACK_DATA_US;
                if (auto s = find(r32(b))) { s->peerMax = std::max(s->peerMax, r64(b + 4)); queue(s); }
                b += 12; break;
            }
            case F_RESET: want = ACK_DATA_US; if (auto s = find(r32(b))) { s->dead = true; s->cv.notify_all(); } b += 4; break;
            case F_DGRAM: {
                want = std::min(want, ACK_DGRAM_US);
                const long k = onDgram(now, b, (size_t)(e - b));
                if (k < 0) return std::min(want, ACK_DATA_US);
                b += k; break;
            }
            case F_DCLOSE: {                  // the server forgot this flow (long pause): say the address again with the next datagram
                want = ACK_DATA_US; auto i = flows_.find(r32(b)); if (i != flows_.end()) i->second->known = false;
                b += 4; break;
            }
            case F_CLOSE: end(b < e ? *b : 0); return NEVER;
            default: return want;
        }
    }
    return want;
}

void Session::end(int reason) {
    if (dead >= 0) return;
    dead = reason;
    for (auto& s : streams_) s.second->cv.notify_all();
    for (auto& f : flows_) f.second->cv.notify_all();
}

// ================================================================================ acknowledgements, loss, speed
void Session::onAck(int64_t now, int64_t delay, const uint8_t* rs, size_t n) {
    Sent* newest = nullptr; int64_t newestPn = 0, got = 0, upto = 0; bool spurious = false;
    for (size_t i = 0; i < n; i++) {
        const int64_t hi = r32(rs + 8 * i), lo = r32(rs + 8 * i + 4);
        const int64_t a = std::max(lo, sentBase_), b = std::min(hi, sentBase_ + sentN_ - 1);
        if (!sentN_ || a > b) continue;
        largestAcked_ = std::max(largestAcked_, b);
        for (int64_t pn = a; pn <= b; pn++) {
            Sent& p = sentAt((int)(pn - sentBase_));
            upto = std::max(upto, p.ackUpto);
            if (p.state == S_ACKED) continue;
            if (p.state == S_QUIET) { p.state = S_ACKED; continue; }
            if (p.state == S_LOST) spurious = true; else inflight_ -= p.size;
            p.state = S_ACKED; got += p.size;
            if (pn > newestPn) { newestPn = pn; newest = &p; }
            if (p.size > std::min(mss_, BASE)) { bigLost_ = 0; bigOk_ = now; }
            if (cfg_.ports) cfg_.ports->result(p.way, true);
            std::vector<Item> items; items.swap(p.items);
            for (const Item& it : items) itemAcked(now, it);
        }
    }
    // the server has our ACKs up to here: older ranges need not be repeated
    if (upto > floor_) {
        floor_ = upto;
        while (!ranges_.empty() && ranges_.back().a <= upto) ranges_.pop_back();
        if (!ranges_.empty()) ranges_.back().b = std::max(ranges_.back().b, upto + 1);
    }
    if (!newest) return;
    if (spurious) reorder_ = std::min(reorder_ + 2000 + srtt / 16, srtt / 2 + 4000);
    ptoCount_ = 0;
    silentSince_ = NEVER;                     // only this is a sign of life: the server got something
    delivered_ += got; deliveredAt_ = now;
    loss_ *= std::pow(0.98, (double)std::max<int64_t>(1, std::min<int64_t>(50, got / 1200)));
    if (n && (int64_t)r32(rs) == newestPn) {
        const int64_t raw = std::max<int64_t>(1, now - newest->time), r = raw > delay + minRtt ? raw - delay : std::min(raw, std::max(raw - delay, minRtt));
        latest_ = r; rttvar_ = (rttvar_ * 3 + std::abs(srtt - r)) / 4; srtt = (srtt * 7 + r) / 8;
        roundRtt_ = std::min(roundRtt_, r);
        if (now > lowAt_ + 250000) { lowBefore_ = low_; low_ = r; lowAt_ = now; }
        low_ = std::min(low_, r);
        if (r <= minRtt) { minRtt = r; minRttAt_ = now; }
    }
    const int64_t took = std::max<int64_t>(1, std::max(now - newest->deliveredAt, newest->time - newest->firstAt));
    firstAt_ = newest->time;
    const bool newRound = newest->delivered >= roundEnd_;
    if (newRound) { round_++; reorder_ = std::max<int64_t>(2000, reorder_ * 31 / 32); roundEnd_ = delivered_; }
    if (took >= minRtt / 2) {
        const int64_t r = (int64_t)((double)(delivered_ - newest->delivered) * 1e6 / (double)took);
        if (!newest->appLimited || r > maxBw()) {
            if (avg_ == 0) avg_ = (double)r; else avg_ += ((double)r - avg_) * std::min(1.0, (double)got / std::max(1.0, avg_ / 4));     // over about a quarter second
            while (!bw_.empty() && bw_.back().rate <= r) bw_.pop_back();
            bw_.push_back({round_, r, now});
        }
    }
    while (bw_.size() > 1 && bw_.front().round + 10 < round_ && bw_.front().at + 2000000 < now) bw_.pop_front();
    control(now, newRound, newest->appLimited);
    detect(now);
}

// Bytes for how far the round trip jumps by itself on a mobile link (blocks, repeats at the antenna), without the queue.
int64_t Session::jumps(int64_t now) const {
    const int64_t l = std::min(low_, lowBefore_), queue = std::max<int64_t>(0, l - minRtt);
    int64_t j = std::max<int64_t>(0, std::min<int64_t>(150000, srtt + 2 * rttvar_ - l));
    // a game runs: what already waits in the queue counts. Otherwise speed goes first.
    j = gaming(now) ? std::min<int64_t>(j, 60000) - 2 * queue : j - queue / 2;
    return (int64_t)((double)speed(now) * (double)std::max<int64_t>(0, j) / 1e6);
}

void Session::control(int64_t now, bool newRound, bool app) {
    if (mode_ == STARTUP) {
        if (newRound) {
            const int64_t lim = gaming(now) ? minRtt * 3 / 2 + 15000 : minRtt * 2 + 50000;
            const bool q = roundRtt_ != NEVER && roundRtt_ > lim;
            roundRtt_ = NEVER;
            if (!app) { if (maxBw() > fullBw_ * 5 / 4) { fullBw_ = maxBw(); fullN_ = 0; } else fullN_++; }
            if (fullN_ >= 3 || (q && fullBw_ > 0)) mode_ = DRAIN;
        }
    } else if (mode_ == CRUISE) {
        const int64_t n = std::max<int64_t>(minRtt, 10000);
        if (now >= cycleAt_ + n && (cycle_ != 1 || inflight_ <= bdp() || now >= cycleAt_ + 3 * n)) { cycle_ = (cycle_ + 1) % 8; cycleAt_ = now; }
        if (newRound) roundRtt_ = NEVER;
    } else if (mode_ == PROBE_RTT) {
        // the time counts from when the queue is really empty: measured too early, a queue would pass for the distance
        if (probeRttEnd_ == 0) {
            if (inflight_ <= cwnd(now) || now > minRttAt_ + 12000000) { probeRttEnd_ = now + 60000 + minRtt; roundRtt_ = NEVER; }
        } else if (now >= probeRttEnd_) {
            minRtt = std::max<int64_t>(1, std::min(roundRtt_, latest_)); minRttAt_ = now;
            mode_ = fullBw_ > 0 ? CRUISE : STARTUP; cycle_ = 2; cycleAt_ = now;
        }
    }
    if (mode_ == DRAIN && inflight_ <= std::max(bdp(), MIN_CWND)) { mode_ = CRUISE; cycle_ = 2; cycleAt_ = now; }
    if (mode_ == CRUISE && now > minRttAt_ + 10000000) {
        if (app) { minRtt = std::min(low_, lowBefore_); minRttAt_ = now; }
        else { mode_ = PROBE_RTT; roundRtt_ = NEVER; probeRttEnd_ = 0; }
    }
}

int64_t Session::rate(int64_t now) const {
    const int64_t first = (int64_t)32 * 1200 * 1000000 / std::max<int64_t>(1000, srtt), m = speed(now);
    int64_t r = first;
    if (m) {
        const bool game = careful(now); double g = 1;
        if (mode_ == STARTUP) g = gaming(now) ? 1.8 : 2.77;
        else if (mode_ == DRAIN) g = .4;
        else if (mode_ == PROBE_RTT) g = 1;
        else if (cycle_ == 0) g = game ? 1.1 : 1.25;
        else if (cycle_ == 1) g = game ? .85 : .75;
        r = (int64_t)((double)m * g);
        if (mode_ == STARTUP) r = std::max(r, first);
    }
    r = std::max<int64_t>(r, 20000);
    return cfg_.rate > 0 ? std::min(r, cfg_.rate) : r;
}

int64_t Session::cwnd(int64_t now) const {
    if (ptoCount_ >= 2) return 2 * 1452;      // nothing comes back: only ask, do not flood
    const int64_t m = speed(now);
    if (!m) return 32 * 1452;
    const int64_t b = (int64_t)((double)m * (double)minRtt / 1e6);
    int64_t w;
    if (mode_ == PROBE_RTT) w = b / 2;
    else if (mode_ == STARTUP) w = std::max<int64_t>(b * 29 / 10 + 2 * jumps(now), 32 * 1452) + 16 * 1452;
    else if (careful(now)) w = b * 9 / 8 + jumps(now) + 6 * 1452;       // a game or a call runs: hardly anything may wait in the queue
    else if (gaming(now)) w = b * 5 / 4 + jumps(now) + 8 * 1452;
    else w = b * 2 + 2 * jumps(now) + 16 * 1452;
    return std::max(w, MIN_CWND);
}

void Session::detect(int64_t now) {
    lossAt_ = NEVER;
    const int64_t wait = std::max(srtt, latest_) + std::max(srtt / 8, reorder_);
    for (int i = 0; i < sentN_; i++) {
        if (sentBase_ + i + 3 > largestAcked_) break;
        Sent& p = sentAt(i);
        if (p.state != S_FLY) continue;
        if (p.time + wait > now) { lossAt_ = p.time + wait; break; }
        lose(now, p, true);
    }
    // records of lost packets stay a while: an ACK may still come for them
    const int64_t keep = 2 * srtt + 100000;
    while (sentN_ > 0) {
        Sent& p = sentAt(0);
        if (p.state == S_FLY || (p.state == S_LOST && p.time + keep > now) || (p.state == S_QUIET && sentBase_ >= largestAcked_)) break;
        p.items.clear();
        sentHead_ = (sentHead_ + 1) & (sent_.size() - 1); sentN_--; sentBase_++;
    }
}

void Session::shrink(int64_t now, int to) { mss_ = std::min(to, cfg_.maxPayload); step_ = stepFail_ = bigLost_ = 0; stepAt_ = now + 30000000; }

void Session::lose(int64_t now, Sent& p, bool count) {
    p.state = S_LOST; inflight_ -= p.size;
    std::vector<Item> items; items.swap(p.items);
    const int first = items.empty() ? -1 : items[0].kind, size = p.size, way = p.way;
    const bool probe = first == I_PROBE;
    if (!probe && cfg_.ports) cfg_.ports->result(way, false);
    if (first == I_TEST) return;              // its port is closed: that says nothing about the link
    if (!probe && size > SMALL + 28 && mss_ <= BASE && mss_ > SMALL && ++bigLost_ >= 6 && now > bigOk_ + 1000000) shrink(now, SMALL);
    if (count && !probe) {
        loss_ += (1 - loss_) * 0.02;
        // large packets stopped getting through (another path): back to the size that always does
        if (size > BASE + 28 && mss_ > BASE && ++bigLost_ >= 12) shrink(now, BASE);
    }
    for (const Item& it : items) switch (it.kind) {
        case I_DATA: {
            auto s = find(it.id); if (!s) break;
            if (it.fin && !s->finAcked) s->finSent = false;
            const int64_t end = it.off + it.len, from = std::max(it.off, s->base);
            if (from < end && !s->has(from, end)) s->lost.push_back({from, end});
            queue(s); break;
        }
        case I_PROBE:
            stepOut_ = false;
            if (++stepFail_ >= 3) { stepFail_ = 0; stepAt_ = now + 600000000; } else stepAt_ = now + srtt;
            break;
        case I_ADDR: break;
        default: ctrl_.push_back(it);
    }
}

void Session::itemAcked(int64_t now, const Item& it) {
    if (it.kind == I_DATA) {
        auto s = find(it.id); if (!s) return;
        if (it.fin) s->finAcked = true;
        int64_t a = std::max(it.off, s->base), b = it.off + it.len;
        if (b > s->base && it.len > 0) {
            // everything that touches a .. b becomes one range
            auto i = s->acked.upper_bound(a);
            if (i != s->acked.begin()) { auto p = std::prev(i); if (p->second >= a) { a = p->first; b = std::max(b, p->second); s->acked.erase(p); } }
            for (i = s->acked.lower_bound(a); i != s->acked.end() && i->first <= b;) { b = std::max(b, i->second); i = s->acked.erase(i); }
            if (a <= s->base) {
                const size_t was = s->n;
                s->drop((size_t)(b - s->base)); queuedOut -= (int64_t)(was - s->n); s->base = b;
                s->cv.notify_all();
            } else s->acked[a] = b;
        }
        reap(s);
    } else if (it.kind == I_ADDR) { auto f = flows_.find(it.id); if (f != flows_.end()) f->second->known = true; }
    else if (it.kind == I_PROBE) { stepOut_ = false; stepFail_ = 0; mss_ = std::max(mss_, (int)it.len); step_++; stepAt_ = now; }
}

// ================================================================================ streams
void Session::forget(const StreamP& s0) {
    StreamP s = s0;                           // the table may hold the last reference
    auto i = streams_.find(s->id); if (i == streams_.end() || i->second != s) return;
    streams_.erase(i);
    for (auto& d : s->ready) held -= (int64_t)d.size();
    for (auto& d : s->seg) held -= (int64_t)d.second.size();
    extra -= s->win - cfg_.firstWindow; queuedOut -= (int64_t)s->n;
    s->n = 0; std::vector<uint8_t>().swap(s->ring); s->ready.clear(); s->seg.clear();
    s->dead = true;                           // it may still stand in a send queue
    s->cv.notify_all();
}

void Session::onData(uint32_t id, int64_t off, const uint8_t* d, size_t n, bool fin) {
    auto s = find(id); if (!s || s->dead) return;
    const int64_t end = off + (int64_t)n;
    if (off < 0 || end > s->given + 65536) return;
    if (fin) s->end = end;
    bool news = fin;
    if (end > s->inNext && n > 0) {
        if (off <= s->inNext) {
            const size_t cut = (size_t)(s->inNext - off);
            s->ready.emplace_back(d + cut, d + n); held += (int64_t)(n - cut); s->inNext = end;
            for (auto i = s->seg.begin(); i != s->seg.end() && i->first <= s->inNext; i = s->seg.erase(i)) {
                const int64_t stop = i->first + (int64_t)i->second.size();
                if (stop <= s->inNext) { held -= (int64_t)i->second.size(); continue; }
                const size_t old = (size_t)(s->inNext - i->first);
                held -= (int64_t)old; s->inNext = stop;
                if (old) s->ready.emplace_back(i->second.begin() + (long)old, i->second.end()); else s->ready.push_back(std::move(i->second));
            }
            news = true;
        } else {
            Bytes& x = s->seg[off];
            if (x.size() < n) { held += (int64_t)(n - x.size()); x.assign(d, d + n); }
        }
    }
    if (news) s->cv.notify_all();
}

StreamP Session::openStream() {
    auto s = std::make_shared<Stream>();
    s->id = nextId_++; s->peerMax = cfg_.peerWindow; s->given = s->win = cfg_.firstWindow;
    return streams_[s->id] = s;
}

long Session::write(int64_t now, Stream& s, const uint8_t* d, size_t n) {
    if (dead >= 0 || s.dead || s.fin) return -1;
    const int64_t most = queuedOut > OUT_TOTAL ? OUT_LEAST : std::max(OUT_LEAST, std::min(OUT_MOST, 4 * cwnd(now)));
    const size_t k = (size_t)std::max<int64_t>(0, std::min<int64_t>((int64_t)n, most - (int64_t)s.n));
    if (s.n == 0) s.hot = 0;
    if (k) { s.put(d, k); queuedOut += (int64_t)k; }
    if (auto p = find(s.id)) queue(p);
    return (long)k;
}

int Session::read(Stream& s, size_t most, Bytes& out) {
    if (!s.ready.empty()) {
        out = std::move(s.ready.front()); s.ready.pop_front();
        size_t sum = out.size(), k = 0;
        while (k < s.ready.size() && sum + s.ready[k].size() <= most) sum += s.ready[k++].size();
        if (k) {
            out.reserve(sum);
            for (; k; k--) { out.insert(out.end(), s.ready.front().begin(), s.ready.front().end()); s.ready.pop_front(); }
        }
        s.read += (int64_t)out.size(); held -= (int64_t)out.size();
        if (s.end < 0 && !s.maxQueued && s.given - s.read <= s.win - cfg_.firstWindow / 4) {
            s.maxQueued = true;
            if (held > cfg_.sessionCap) starved_.push_back(s.id); else ctrl_.push_back({I_MAX, false, s.id, 0, 0});
        }
        if (held <= cfg_.sessionCap / 2 && !starved_.empty()) { for (uint32_t id : starved_) ctrl_.push_back({I_MAX, false, id, 0, 0}); starved_.clear(); }
        return GOT;
    }
    if (s.end >= 0 && s.end == s.inNext) { s.eofRead = true; if (auto p = find(s.id)) reap(p); return END; }
    return s.dead || dead >= 0 ? GONE : WAIT;
}

// A connection that empties its window gets a larger one, as long as there is memory for all of them.
void Session::grant(Stream& s) {
    if (s.given - s.inNext < s.win / 2 && held < cfg_.sessionCap / 2) {
        const int64_t add = std::min(s.win, std::min(cfg_.window - s.win, cfg_.sessionCap - extra));
        if (add > 0) { s.win += add; extra += add; }
    } else if (held > cfg_.sessionCap * 3 / 4 && s.win > cfg_.firstWindow) { extra -= s.win - cfg_.firstWindow; s.win = cfg_.firstWindow; }
    s.given = std::max(s.given, s.read + s.win);
}

// The app is done with it. What was finished cleanly still goes out; anything else is broken off.
void Session::closeStream(const StreamP& s) {
    if (find(s->id) != s) return;
    if (s->fin && s->eofRead && !s->dead) { reap(s); return; }
    if (!s->dead) ctrl_.push_back({I_RESET, false, s->id, 0, 0});
    forget(s);
}

void Session::queue(const StreamP& s) {
    if (!s->queued && !s->dead && s->wants()) { s->queued = true; (s->hot < HOT ? hotQ_ : bulkQ_).push_back(s); }
}

// ================================================================================ datagrams
FlowP Session::openFlow(const std::string& host, int port) {
    auto f = std::make_shared<Flow>();
    f->id = nextFlow_++; f->host = host; f->port = port;
    return flows_[f->id] = f;
}

void Session::sendDgram(int64_t now, const FlowP& f, const uint8_t* d, size_t n) {
    if (dead >= 0 || f->closed || dq_.size() >= 1024 || !n) return;
    f->seq = (f->seq + 1) & 0xffff;
    const size_t room = (size_t)(mss_ - OVERHEAD - 10) - (f->known ? 0 : f->host.size() + 3);
    if (n <= room) {
        Dout o{f, f->seq, 0, 0, Bytes(d, d + n)};
        // a small packet (game, voice) on a link that loses some: the same once more a moment later. The receiver takes whichever
        // comes first, so a single lost packet is not noticed.
        if (loss_ > 0.01 && n <= 400 && again_.size() < 256) again_.push_back({now + std::max<int64_t>(3000, std::min<int64_t>(12000, srtt / 8)), o});
        dq_.push_back(std::move(o));
    } else {
        const size_t part = room - 2, k = (n + part - 1) / part;
        if (k > 60) return;
        for (size_t i = 0; i < k; i++) dq_.push_back({f, f->seq, (int)i, (int)k, Bytes(d + i * part, d + std::min(n, (i + 1) * part))});
    }
    game(now, n);
}

// Steady small packets = a game or a call is running.
void Session::game(int64_t now, size_t n) {
    if (n > 600) return;
    if (now > gameT_ + 1000000) { if (gameN_ >= 16) gameUntil_ = now + 4000000; gameN_ = 0; gameT_ = now; }
    gameN_++;
}

void Session::closeFlow(const FlowP& f) {
    f->closed = true; f->cv.notify_all();
    auto i = flows_.find(f->id);
    if (i != flows_.end() && i->second == f) { ctrl_.push_back({I_DCLOSE, false, f->id, 0, 0}); flows_.erase(i); }
}

// Returns the length of the frame, -1 = damaged.
long Session::onDgram(int64_t now, const uint8_t* b, size_t n) {
    auto it = flows_.find(r32(b)); FlowP f = it == flows_.end() ? nullptr : it->second;
    const int seq = r16(b + 4), flags = b[6]; int idx = 0, cnt = 0;
    size_t p = 7;
    if (flags & DG_ADDR) { if (p >= n) return -1; p += (size_t)b[p] + 3; }
    if (flags & DG_FRAG) { if (p + 2 > n) return -1; idx = b[p]; cnt = b[p + 1]; p += 2; }
    if (p + 2 > n) return -1;
    const size_t from = p + 2, next = from + (size_t)r16(b + p);
    if (next > n) return -1;
    if (!f) return (long)next;
    const int ahead = (int16_t)(uint16_t)(seq - f->last);
    if (f->any && ahead <= 0 && (-ahead >= 64 || (f->bits >> -ahead & 1))) return (long)next;      // the repeated copy
    Bytes d(b + from, b + next);
    if (flags & DG_FRAG) {
        if (!cnt || idx >= cnt) return (long)next;
        size_t k = 0; while (k < f->frags.size() && !(f->frags[k].seq == seq && (int)f->frags[k].parts.size() == cnt)) k++;
        if (k == f->frags.size()) {
            if (f->frags.size() >= 8) { f->frags.pop_front(); k--; }
            f->frags.push_back({seq, std::vector<Bytes>((size_t)cnt), std::vector<bool>((size_t)cnt)});
        }
        Flow::Frag& g = f->frags[k];
        g.parts[(size_t)idx] = std::move(d); g.have[(size_t)idx] = true;
        for (bool h : g.have) if (!h) return (long)next;
        d.clear(); for (auto& x : g.parts) d.insert(d.end(), x.begin(), x.end());
        f->frags.erase(f->frags.begin() + (long)k);
    }
    if (!f->any || ahead > 0) { f->bits = !f->any || ahead >= 64 ? 1 : f->bits << ahead | 1; f->last = seq; f->any = true; }
    else f->bits |= (uint64_t)1 << -ahead;
    game(now, next - from);
    f->inBytes += d.size(); f->in.push_back(std::move(d));
    while (f->in.size() > 1 && f->inBytes > FLOW_BUF) { Bytes old; f->take(old); }       // the oldest go: a game needs its newest state
    f->cv.notify_one();
    return (long)next;
}

// ================================================================================ packets out
int64_t Session::putAck(int64_t now) {
    ackDue_ = NEVER; pending_ = 0;
    if (ranges_.empty()) return 0;
    const int64_t hi = ranges_[0].a;
    p8(shortAcks ? F_ACKS : F_ACK);
    const int n = std::min(shortAcks && spraying() ? 64 : MAX_RANGES, (int)ranges_.size());
    p32((uint32_t)hi); p16((int)std::min<int64_t>(65535, (now - largestAt_) / 100)); p8(n);
    for (int i = 0; i < n; i++) {
        const Range& r = ranges_[(size_t)i];
        if (!shortAcks) { p32((uint32_t)r.a); p32((uint32_t)r.b); continue; }
        if (i) var((uint64_t)(ranges_[(size_t)i - 1].b - r.a));
        var((uint64_t)(r.a - r.b));
    }
    return hi;                                // the older ones were told many times already
}

Bytes Session::poll(int64_t now) {
    if (dead >= 0) return {};
    out_.clear();
    if (closing_ >= 0) { p8(F_CLOSE); p8(closing_); Bytes r = seal(now, {}, false, 0); end(closing_); return r; }
    timers(now);
    if (dead >= 0) return {};
    while (!again_.empty() && again_.front().due <= now) { dq_.push_back(std::move(again_.front().o)); again_.pop_front(); }
    const bool ack = ackDue_ <= now, urgent = !ctrl_.empty() || !dq_.empty() || probes_ > 0 || ping_, work = !hotQ_.empty() || !bulkQ_.empty();
    const bool may = work && pace_ <= now && inflight_ < cwnd(now);
    if (!(ack || urgent || may)) {
        if (!work) appLimit_ = delivered_ + std::max<int64_t>(1, inflight_);
        return probeSize(now);
    }
    const int limit = mss_ - TAG;
    std::vector<Item> items;
    const int64_t upto = pending_ > 0 || ack ? putAck(now) : 0;
    if (knows && (upto || probes_ > 0)) { p8(F_HOP); p8(hop); }
    const int base = at();
    if (ping_) { ping_ = false; p8(F_PING); }
    while (at() + 13 <= limit && !ctrl_.empty()) {
        const Item it = ctrl_.front(); ctrl_.pop_front();
        if (it.kind == I_MAX) {
            auto s = find(it.id); if (!s) continue;
            s->maxQueued = false; grant(*s);
            p8(F_MAX); p32(it.id); p64(s->given);
        } else { p8(it.kind == I_RESET ? F_RESET : F_DCLOSE); p32(it.id); }
        items.push_back(it);
    }
    while (!dq_.empty()) {
        Dout& o = dq_.front(); Flow& f = *o.f;
        if (at() + (int)dgramLen(o.d.size(), f, o.cnt) > limit) {
            if (at() <= HDR) { dq_.pop_front(); continue; }              // the packet size went down meanwhile: it can never fit
            break;
        }
        p8(F_DGRAM); p32(f.id); p16(o.seq);
        p8((f.known ? 0 : DG_ADDR) | (o.cnt > 0 ? DG_FRAG : 0));
        if (!f.known) { p8((int)f.host.size()); out_.insert(out_.end(), f.host.begin(), f.host.end()); p16(f.port); items.push_back({I_ADDR, false, f.id, 0, 0}); }
        if (o.cnt > 0) { p8(o.idx); p8(o.cnt); }
        p16((int)o.d.size()); out_.insert(out_.end(), o.d.begin(), o.d.end());
        dq_.pop_front();
    }
    const bool forced = probes_ > 0; bool data = false;
    if ((may || forced) && dq_.empty()) while (at() + 40 <= limit && putStream(limit, items)) data = true;
    if (forced) { probes_--; if (at() == base) p8(F_PING); }
    bool el = at() > base;
    if (!el && upto && ++acksAlone_ >= 24) { acksAlone_ = 0; p8(F_PING); el = true; }      // ACKs alone are never acknowledged: now and then ask for it
    if (out_.empty()) return {};
    if (!items.empty()) asks = true;
    Bytes r = seal(now, std::move(items), el, upto);
    if (data) pace_ = std::max(pace_, now - BURST_US) + (int64_t)r.size() * 1000000 / rate(now);
    return r;
}

// One piece of one stream: repeats first, then new data. New and small streams go before downloads.
bool Session::putStream(int limit, std::vector<Item>& items) {
    for (;;) {
        const bool first = !hotQ_.empty(); auto& q = first ? hotQ_ : bulkQ_;
        if (q.empty()) return false;
        StreamP s = q.front(); q.pop_front();
        s->queued = false;
        if (s->dead || !s->wants()) continue;
        const int64_t room = limit - at() - 15; int64_t off, end;
        if (!s->lost.empty()) {
            const Range l = s->lost.front(); s->lost.pop_front();
            off = std::max(l.a, s->base);
            if (off >= l.b) { queue(s); continue; }
            end = std::min(l.b, off + room);
            if (end < l.b) s->lost.push_front({end, l.b});
        } else { off = s->next; end = std::min(std::min(s->endOff(), s->peerMax), off + room); s->next = end; }
        const bool fin = s->fin && end == s->endOff() && s->next == end; const size_t n = (size_t)(end - off);
        if (fin) s->finSent = true;
        p8(fin ? F_FIN : F_DATA); p32(s->id); p64(off); p16((int)n);
        const size_t k = out_.size(); out_.resize(k + n); s->copyOut((size_t)(off - s->base), out_.data() + k, n);
        items.push_back({I_DATA, fin, s->id, (int32_t)n, off});
        s->hot += (int64_t)n;
        // a stream that is still short stays in front until it is empty; downloads take turns
        if (first && s->hot < HOT && s->wants()) { s->queued = true; hotQ_.push_front(s); } else queue(s);
        return true;
    }
}

// Tries the next larger packet size; it carries nothing, so a network that drops it costs nothing.
Bytes Session::probeSize(int64_t now) {
    while (step_ < NSTEPS && STEPS[step_] <= mss_) step_++;
    if (stepOut_ || step_ >= NSTEPS || STEPS[step_] > cfg_.maxPayload || now < stepAt_) return {};
    stepOut_ = true; out_.clear(); p8(F_PING); out_.resize((size_t)(STEPS[step_] - OVERHEAD));      // F_PAD = 0
    return seal(now, {Item{I_PROBE, false, 0, STEPS[step_], 0}}, true, 0);
}

Bytes Session::way(int64_t now) {
    out_.clear(); p8(F_WAY);
    const bool el = ++acksAlone_ >= 24;       // now and then an answer, so what was sent can be forgotten
    if (el) { acksAlone_ = 0; p8(F_PING); }
    return seal(now, {}, el, 0);
}
Bytes Session::probe(int64_t now, int size) { out_.clear(); p8(F_PROBE); p16(size); out_.resize(out_.size() + (size_t)size); return seal(now, {}, false, 0); }
Bytes Session::note(int64_t now, const std::string& t) {
    out_.clear(); p8(F_NOTE); const size_t n = std::min<size_t>(250, t.size()); p8((int)n); out_.insert(out_.end(), t.begin(), t.begin() + (long)n);
    return seal(now, {}, false, 0);
}
Bytes Session::test(int64_t now) { out_.clear(); p8(knows ? F_TEST : F_PING); return seal(now, {Item{I_TEST, false, 0, 0, 0}}, true, 0); }

Bytes Session::seal(int64_t now, std::vector<Item>&& items, bool eliciting, int64_t upto) {
    const int64_t pn = pn_++;
    Bytes p = header(cid_, pn, out_.size() + TAG);
    const Bytes c = tx_.seal((uint64_t)pn, out_.data(), out_.size());
    p.insert(p.end(), c.begin(), c.end());
    mask(mask_, p.data(), p.size());
    if (inflight_ == 0) firstAt_ = deliveredAt_ = now;
    if ((size_t)sentN_ == sent_.size()) {
        std::vector<Sent> n(2 * sent_.size());
        for (int i = 0; i < sentN_; i++) n[(size_t)i] = std::move(sentAt(i));
        sent_.swap(n); sentHead_ = 0;
    }
    Sent& s = sentAt(sentN_++);
    s.time = now; s.size = (int)p.size() + 28; s.way = 0; s.state = eliciting ? S_FLY : S_QUIET; s.appLimited = appLimit_ > delivered_;
    s.delivered = delivered_; s.deliveredAt = deliveredAt_; s.firstAt = firstAt_; s.ackUpto = upto; s.items = std::move(items);
    if (eliciting) { inflight_ += s.size; lastEl_ = now; if (silentSince_ == NEVER) silentSince_ = now; }
    if (pn >= PN_MAX) closing_ = 0;
    if (sentN_ > 200000) end(0);
    return p;
}

// ================================================================================ time
void Session::timers(int64_t now) {
    if (lossAt_ <= now) detect(now);
    if (inflight_ > 0 && now >= lastEl_ + pto()) {
        // everything under way may be gone (dead spot, new network): send the oldest data again
        const bool all = ++ptoCount_ >= 2; int n = 0;
        for (int i = 0; i < sentN_; i++) {
            Sent& p = sentAt(i); if (p.state != S_FLY) continue;
            lose(now, p, false);
            if (++n >= 2 && !all) break;
        }
        probes_ = all ? 4 : 2; lastEl_ = now;
    }
    if (silentSince_ != NEVER && now > silentSince_ + patience()) { silentEnd = true; end(0); }
    if (heard_ && now > lastRx + 1000000) { heard_ = false; if (inflight_ == 0) ping_ = true; }
    // the router's address translation forgets a silent UDP port after ~30 s
    if (now > lastEl_ + keepUs()) ping_ = kept = true;
}

int64_t Session::nextTimeout(int64_t now) const {
    int64_t t = std::min(lastEl_ + keepUs() + 1, std::min(ackDue_, lossAt_));
    if (heard_) t = std::min(t, lastRx + 1000001);
    if (inflight_ > 0 || probes_ > 0) t = std::min(t, lastEl_ + pto());
    if (!again_.empty()) t = std::min(t, again_.front().due);
    if ((!hotQ_.empty() || !bulkQ_.empty()) && inflight_ < cwnd(now)) t = std::min(t, pace_);
    if (!stepOut_ && step_ < NSTEPS && STEPS[step_] <= cfg_.maxPayload) t = std::min(t, stepAt_);
    if (silentSince_ != NEVER) t = std::min(t, silentSince_ + patience() + 1);
    return t;
}

void Session::moved(int64_t now) {
    for (int i = 0; i < sentN_; i++) { Sent& p = sentAt(i); if (p.state == S_FLY) lose(now, p, false); }
    bw_.clear(); avg_ = 0; fullBw_ = 0; fullN_ = 0; mode_ = STARTUP;
    minRtt = 1000000; minRttAt_ = now; roundRtt_ = NEVER;
    mss_ = std::min(BASE, cfg_.maxPayload); step_ = stepFail_ = 0; stepOut_ = false; stepAt_ = now + 1000000;
    pace_ = 0; silentSince_ = NEVER;
    ask();
}

// ================================================================================ packet header
Bytes header(const Bytes& cid, int64_t pn, size_t room) {
    Bytes p; p.reserve(HDR + room); p.assign(cid.begin(), cid.begin() + 8);
    for (int s = 24; s >= 0; s -= 8) p.push_back((uint8_t)((uint32_t)pn >> s));
    return p;
}
static uint32_t le(const uint8_t* b) { return (uint32_t)b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16 | (uint32_t)b[3] << 24; }
void maskKey(const Bytes& key, uint32_t out[8]) { for (int i = 0; i < 8; i++) out[i] = le(key.data() + 4 * i); }

// One ChaCha20 block: the last 16 bytes of the packet are its counter and nonce.
void mask(const uint32_t key[8], uint8_t* p, size_t n) {
    uint32_t s[16] = {0x61707865, 0x3320646e, 0x79622d32, 0x6b206574}, x[16];
    memcpy(s + 4, key, 32);
    for (int i = 0; i < 4; i++) s[12 + i] = le(p + n - 16 + 4 * i);
    memcpy(x, s, sizeof x);
    auto rot = [](uint32_t v, int k) { return v << k | v >> (32 - k); };
    auto q = [&](int a, int b, int c, int d) {
        x[a] += x[b]; x[d] = rot(x[d] ^ x[a], 16); x[c] += x[d]; x[b] = rot(x[b] ^ x[c], 12);
        x[a] += x[b]; x[d] = rot(x[d] ^ x[a], 8); x[c] += x[d]; x[b] = rot(x[b] ^ x[c], 7);
    };
    for (int i = 0; i < 10; i++) { q(0, 4, 8, 12); q(1, 5, 9, 13); q(2, 6, 10, 14); q(3, 7, 11, 15); q(0, 5, 10, 15); q(1, 6, 11, 12); q(2, 7, 8, 13); q(3, 4, 9, 14); }
    for (int i = 0; i < 3; i++) { const uint32_t v = x[i] + s[i]; for (int k = 0; k < 4; k++) p[4 * i + k] ^= (uint8_t)(v >> (8 * k)); }
}

}  // namespace udp
}  // namespace ajk
