#include "ajaktun.h"
#include <algorithm>
#include <chrono>
#include <cstring>
#if defined(_WIN32)
  #define WIN32_LEAN_AND_MEAN
  #define NOMINMAX
  #include <windows.h>
#endif

namespace ajk {
namespace tun {
namespace {
enum { FIN = 1, SYN = 2, RST = 4, PSH = 8, ACK = 16, P_ICMP = 1, P_TCP = 6, P_UDP = 17 };
constexpr int BUSY_WAIT = 1;                  // ms, when a connection was busy at the end of a batch

int64_t nowMs() { static const auto t0 = std::chrono::steady_clock::now(); return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count() + 1; }
int r16(const uint8_t* b) { return b[0] << 8 | b[1]; }
uint32_t r32(const uint8_t* b) { return (uint32_t)b[0] << 24 | (uint32_t)b[1] << 16 | (uint32_t)b[2] << 8 | b[3]; }
void w16(uint8_t* b, uint32_t v) { b[0] = (uint8_t)(v >> 8); b[1] = (uint8_t)v; }
void w32(uint8_t* b, uint32_t v) { w16(b, v >> 16); w16(b + 2, v); }
bool before(uint32_t a, uint32_t b) { return (int32_t)(a - b) < 0; }

// Internet checksum over 32-bit words in the machine's byte order: the compiler turns it into SIMD.
uint64_t sum(const uint8_t* b, size_t n) {
    uint64_t s = 0; size_t i = 0;
    for (; i + 4 <= n; i += 4) { uint32_t v; memcpy(&v, b + i, 4); s += v; }
    if (i < n) { uint32_t v = 0; memcpy(&v, b + i, n - i); s += v; }
    return s;
}
uint32_t fold16(uint64_t s) { while (s >> 16) s = (s & 0xffff) + (s >> 16); return (uint32_t)s; }
void fold(uint64_t s, uint8_t* to) { const uint16_t v = (uint16_t)~fold16(s); memcpy(to, &v, 2); }
uint64_t odd(uint64_t s) { const uint32_t v = fold16(s); return (v & 0xff) << 8 | v >> 8; }      // a piece that starts at an odd place
void checksum(const uint8_t* seg, size_t n, const uint8_t* x, size_t nx, const uint8_t* y, size_t ny, int proto, uint32_t src, uint32_t dst, uint8_t* to) {
    uint8_t p[12]; w32(p, src); w32(p + 4, dst); p[8] = 0; p[9] = (uint8_t)proto; w16(p + 10, (uint32_t)(n + nx + ny));
    const uint64_t sy = sum(y, ny);
    fold(sum(p, 12) + sum(seg, n) + sum(x, nx) + (nx & 1 ? odd(sy) : sy), to);
}
void ipHeader(uint8_t* b, size_t total, int id, int frag, int proto, uint32_t src, uint32_t dst) {
    b[0] = 0x45; b[1] = 0; w16(b + 2, (uint32_t)total); w16(b + 4, (uint32_t)id); w16(b + 6, (uint32_t)frag); b[8] = 64; b[9] = (uint8_t)proto; b[10] = b[11] = 0;
    w32(b + 12, src); w32(b + 16, dst);
    fold(sum(b, 20), b + 10);
}
bool notAHost(uint32_t dst) { return dst >> 28 >= 14 || dst == 0; }        // multicast, broadcast
}  // namespace

std::string ipText(uint32_t ip) { return std::to_string(ip >> 24) + "." + std::to_string(ip >> 16 & 255) + "." + std::to_string(ip >> 8 & 255) + "." + std::to_string(ip & 255); }

// ================================================================================ byte queue
void Flow::Ring::push(const uint8_t* d, size_t n) {
    if (!n) return;
    if (len + n > b.size()) {
        size_t c = std::max<size_t>(4096, b.size());
        while (c < len + n) c *= 2;
        std::vector<uint8_t> v(c);
        const uint8_t *x, *y; size_t nx, ny; get(0, len, x, nx, y, ny);
        if (nx) memcpy(v.data(), x, nx);
        if (ny) memcpy(v.data() + nx, y, ny);
        b.swap(v); head = 0;
    }
    const size_t at = (head + len) & (b.size() - 1), first = std::min(n, b.size() - at);
    memcpy(b.data() + at, d, first);
    if (first < n) memcpy(b.data(), d + first, n - first);
    len += n;
}
void Flow::Ring::get(size_t off, size_t n, const uint8_t*& x, size_t& nx, const uint8_t*& y, size_t& ny) const {
    x = y = nullptr; nx = ny = 0;
    if (!n) return;
    const size_t at = (head + off) & (b.size() - 1);
    nx = std::min(n, b.size() - at); ny = n - nx;
    x = b.data() + at; y = b.data();
}

// ================================================================================ one connection
Flow::Flow(const Key& k, uint32_t seq, uint16_t wnd, uint32_t iss, const uint8_t* o, size_t n, int mtu)
    : key(k), used_(nowMs()), rcvNxt_(seq + 1), adv_(seq + 1), una_(iss), nxt_(iss + 1), wnd_(wnd), rex_(iss), heard_(nowMs()) {
    for (size_t i = 0; i < n && o[i];) {
        if (o[i] == 1) { i++; continue; }
        const size_t l = i + 1 < n ? o[i + 1] : 0;
        if (l < 2 || i + l > n) break;
        if (o[i] == 2 && l == 4) mss_ = (size_t)r16(o + i + 2);
        if (o[i] == 3 && l == 3) wsTx_ = std::min<int>(o[i + 2], 14);
        if (o[i] == 4 && l == 2) sack_ = true;
        i += l;
    }
    mss_ = std::min(std::max<size_t>(mss_, 88), (size_t)mtu - 40);
}

// ---------------------------------------------------------------- reader thread
void Flow::answerSyn(Engine& e) { std::unique_lock<std::mutex> l(m_, std::try_to_lock); if (l && phase_ == SYN_) synAck(e); }

// A segment from the app. Never waits: when the connection is busy its holder (or settle) takes it from the inbox.
void Flow::deliver(Engine& e, int flags, uint32_t seq, uint32_t ack, uint16_t wnd, const uint8_t* o, size_t no, const uint8_t* d, size_t n) {
    std::unique_lock<std::mutex> ib(inM_);
    if (inbox_.empty()) {
        std::unique_lock<std::mutex> l(m_, std::try_to_lock);
        if (l) { ib.unlock(); segment(e, flags, seq, ack, wnd, o, no, d, n); return; }
    }
    inbox_.push_back({flags, seq, ack, wnd, Bytes(o, o + no), Bytes(d, d + n)});
}
// End of a batch: one ACK for everything that came. False = busy, ask again.
bool Flow::settle(Engine& e) { std::unique_lock<std::mutex> l(m_, std::try_to_lock); if (!l) return false; finish(e); return true; }

// Before the connection is let go: what came meanwhile, and the ACK.
void Flow::finish(Engine& e) {
    for (;;) {
        std::vector<Seg> v;
        { std::lock_guard<std::mutex> l(inM_); v.swap(inbox_); }
        if (v.empty()) break;
        for (auto& x : v) segment(e, x.flags, x.seq, x.ack, x.wnd, x.opts.data(), x.opts.size(), x.data.data(), x.data.size());
    }
    if (ackDue_ && phase_ == OPEN) ack(e);
}

void Flow::segment(Engine& e, int flags, uint32_t seq, uint32_t ak, uint16_t wnd, const uint8_t* o, size_t no, const uint8_t* d, size_t n) {
    if (phase_ == DEAD) return;
    used_ = heard_ = nowMs();
    if (flags & RST) {                        // only one that fits our window: never a stray one of an earlier connection
        if (!before(seq, rcvNxt_) && !before(rcvNxt_ + (uint32_t)RX_MAX, seq)) die(e);
        return;
    }
    if (flags & SYN) { if (phase_ == SYN_) synAck(e); return; }
    if (!(flags & ACK)) return;
    if (phase_ == SYN_) {
        if (ak != nxt_) return;
        phase_ = OPEN; una_ = ak; rto_ = RTO; timerAt_ = 0; wnd_ = (size_t)wnd << std::max(0, wsTx_);
        e.accepted(this);
    } else {
        acked(e, ak, wnd, o, no, !n && !(flags & FIN));
        if (phase_ == DEAD) return;
    }
    if (n || flags & FIN) received(e, seq, d, n, flags & FIN);
    else if (before(seq, rcvNxt_)) ackDue_ = true;       // keepalive, or "is your window still closed?": without an answer the app's side waits or gives up
}

void Flow::acked(Engine& e, uint32_t ak, uint16_t wnd, const uint8_t* o, size_t no, bool bare) {
    const uint32_t fresh = ak - una_, flight = nxt_ - una_;
    const size_t w = (size_t)wnd << std::max(0, wsTx_);
    if (fresh > flight) return;               // older than what we know, or for bytes never sent
    if (fresh) {
        const bool f = finSent_ && ak == nxt_;
        tx_.consume(f ? fresh - 1 : fresh);
        una_ = ak; finAcked_ |= f; dup_ = 0; rto_ = RTO; timerAt_ = 0;
        if (tx_.space() >= TX_MAX / 4) wr_.notify_one();       // not for every ACK: a thread that waits has a full buffer
        have_.erase(std::remove_if(have_.begin(), have_.end(), [&](const std::pair<uint32_t, uint32_t>& r) { return !before(ak, r.first); }), have_.end());
        if (rec_ && before(ak, recover_)) { if (have_.empty()) again(e); }       // the next hole
        else rec_ = false;
    }
    const bool told = sack_ && no && learn(o, no);
    if (!fresh && bare && flight && (told || w == wnd_)) dup_++;
    if (dup_ >= 3 && !rec_) { rec_ = true; recover_ = nxt_; rex_ = una_; if (have_.empty()) again(e); }
    if (rec_ && !have_.empty()) holes(e);
    if (w > wnd_ && flight == fresh) { rto_ = RTO; timerAt_ = 0; }        // it was closed: from now on a lost packet must not wait for the slow window probes
    wnd_ = w;
    push(e);
    if (finAcked_ && rxFin_) die(e);          // both sides have said goodbye
}

// SACK blocks of an ACK. True when there was one.
bool Flow::learn(const uint8_t* o, size_t n) {
    bool any = false;
    for (size_t i = 0; i + 1 < n && o[i];) {
        if (o[i] == 1) { i++; continue; }
        const size_t l = o[i + 1];
        if (l < 2 || i + l > n) break;
        if (o[i] == 5) for (size_t k = i + 2; k + 8 <= i + l; k += 8) {
            uint32_t a = r32(o + k), z = r32(o + k + 4);
            if (!before(una_, a) || !before(a, z) || before(nxt_, z)) continue;       // already covered by the ACK, or nonsense
            any = true;
            have_.erase(std::remove_if(have_.begin(), have_.end(), [&](const std::pair<uint32_t, uint32_t>& r) {
                if (before(r.second, a) || before(z, r.first)) return false;
                if (before(r.first, a)) a = r.first;
                if (before(z, r.second)) z = r.second;
                return true;
            }), have_.end());
            if (have_.size() < 64) { size_t at = 0; while (at < have_.size() && before(have_[at].first, a)) at++; have_.insert(have_.begin() + (long)at, {a, z}); }
        }
        i += l;
    }
    return any;
}

// Sends what is missing between the ranges the app's side has, each part once per recovery.
void Flow::holes(Engine& e) {
    uint32_t at = before(rex_, una_) ? una_ : rex_;
    int left = 16;
    for (size_t i = 0; i < have_.size(); i++) {
        const auto r = have_[i];
        while (before(at, r.first) && left > 0) {
            const size_t off = at - una_;
            const size_t n = std::min(std::min<size_t>(r.first - at, mss_), tx_.len > off ? tx_.len - off : 0);
            if (!n) return;
            emit(e, ACK, at, off, n);
            at += (uint32_t)n; left--;
        }
        if (!left) break;
        if (before(at, r.second)) at = r.second;
    }
    rex_ = at;
}

void Flow::received(Engine& e, uint32_t seq, const uint8_t* d, size_t n, bool fin) {
    if (fin) { hasFin_ = true; finAt_ = seq + (uint32_t)n; }
    if (detached_) {                          // nobody reads it any more: thrown away, but answered, so that the rest of the download still arrives
        const uint32_t end = seq + (uint32_t)n;
        if (before(rcvNxt_, end)) rcvNxt_ = end;
    } else {
        if (before(seq, rcvNxt_)) { const size_t old = std::min<size_t>(rcvNxt_ - seq, n); d += old; n -= old; seq = rcvNxt_; }
        if (seq == rcvNxt_) {
            const size_t k = std::min(n, rx_.space());
            if (k) { rx_.push(d, k); rcvNxt_ += (uint32_t)k; ackBytes_ += k; fillHoles(); rd_.notify_one(); }
        } else if (n && !before(adv_, seq + (uint32_t)n)) {
            // a packet was lost (the adapter's queue was full): kept, and the other side is told at once what is missing
            size_t at = 0; while (at < ooo_.size() && before(ooo_[at].first, seq)) at++;
            if (at == ooo_.size() || ooo_[at].first != seq) ooo_.insert(ooo_.begin() + (long)at, {seq, Bytes(d, d + n)});
            ack(e);
            return;
        }
    }
    endReached();
    ackDue_ = true;
    if (ackBytes_ >= RX_MAX / 4) ack(e);      // a long upload: the app's side must not run out of window while the batch is read
    if (finAcked_ && rxFin_) { ack(e); die(e); }
}
// Everything up to the app's FIN is here.
void Flow::endReached() { if (hasFin_ && finAt_ == rcvNxt_ && !rxFin_) { rcvNxt_++; rxFin_ = ackDue_ = true; rd_.notify_one(); } }
void Flow::fillHoles() {
    while (!ooo_.empty() && !before(rcvNxt_, ooo_[0].first)) {
        const size_t old = rcvNxt_ - ooo_[0].first; const Bytes d = std::move(ooo_[0].second);
        const uint32_t q = ooo_[0].first;
        ooo_.erase(ooo_.begin());
        if (old >= d.size()) continue;
        const size_t k = std::min(d.size() - old, rx_.space());
        rx_.push(d.data() + old, k); rcvNxt_ += (uint32_t)k;
        if (k < d.size() - old) { ooo_.insert(ooo_.begin(), {q, d}); return; }       // no room now: the rest when it was read
    }
}

// ---------------------------------------------------------------- packets to the app
uint16_t Flow::window() {
    const int shift = wsTx_ >= 0 ? WS : 0;
    size_t w = detached_ ? RX_MAX : rx_.space();
    w = std::max<size_t>(w, (size_t)std::max<int32_t>(0, (int32_t)(adv_ - rcvNxt_)));       // never take back what was promised
    w = std::min<size_t>(w, (size_t)0xffff << shift) >> shift;
    adv_ = rcvNxt_ + (uint32_t)(w << shift);
    return (uint16_t)w;
}
// One segment: n bytes from `off` in the send queue (= sequence number `seq`).
void Flow::emit(Engine& e, int flags, uint32_t seq, size_t off, size_t n, const uint8_t* o, size_t no) {
    const uint16_t wnd = flags & SYN ? (uint16_t)std::min<size_t>(RX_MAX, 0xffff) : window();
    const size_t hl = 20 + no;
    uint8_t b[80] = {0};
    w16(b + 20, key.dport); w16(b + 22, key.sport); w32(b + 24, seq); w32(b + 28, rcvNxt_);
    b[32] = (uint8_t)(hl / 4 << 4); b[33] = (uint8_t)flags; w16(b + 34, wnd);
    if (no) memcpy(b + 40, o, no);
    const uint8_t *x, *y; size_t nx, ny; tx_.get(off, n, x, nx, y, ny);
    checksum(b + 20, hl, x, nx, y, ny, P_TCP, key.dst, key.src, b + 36);
    ipHeader(b, 20 + hl + n, e.ipId_++, 0x4000, P_TCP, key.dst, key.src);
    e.write(b, 20 + hl, x, nx, y, ny);        // straight from the send queue: no second copy
    ackDue_ = false; ackBytes_ = 0;
}
void Flow::synAck(Engine& e) {
    uint8_t o[16]; size_t n = 4; o[0] = 2; o[1] = 4; w16(o + 2, (uint32_t)e.mtu_ - 40);
    if (sack_) { o[n++] = 1; o[n++] = 1; o[n++] = 4; o[n++] = 2; }
    if (wsTx_ >= 0) { o[n++] = 1; o[n++] = 3; o[n++] = 3; o[n++] = WS; }
    adv_ = rcvNxt_ + 0xffff;
    emit(e, SYN | ACK, una_, 0, 0, o, n);
    arm(e);
}
void Flow::ack(Engine& e) {
    if (ooo_.empty() || !sack_) { emit(e, ACK, nxt_, 0, 0); return; }
    // what lies behind the hole (at most 3 ranges), so that only the missing part is sent again
    std::vector<std::pair<uint32_t, uint32_t>> r;
    for (auto& x : ooo_) {
        const uint32_t end = x.first + (uint32_t)x.second.size();
        if (!r.empty() && !before(r.back().second, x.first)) { if (before(r.back().second, end)) r.back().second = end; }
        else if (r.size() == 3) break;
        else r.push_back({x.first, end});
    }
    uint8_t o[28] = {1, 1, 5, (uint8_t)(2 + 8 * r.size())};
    for (size_t i = 0; i < r.size(); i++) { w32(o + 4 + 8 * i, r[i].first); w32(o + 8 + 8 * i, r[i].second); }
    emit(e, ACK, nxt_, 0, 0, o, 4 + 8 * r.size());
}
// Sends what the app's window has room for.
void Flow::push(Engine& e) {
    if (phase_ != OPEN) return;
    while (!finSent_) {
        const size_t flight = nxt_ - una_, left = tx_.len - flight;
        if (!left) { if (finQ_) { emit(e, FIN | ACK, nxt_, 0, 0); nxt_++; finSent_ = true; } break; }
        const size_t n = std::min(std::min(left, mss_), wnd_ > flight ? wnd_ - flight : 0);
        if (!n || (n < mss_ && n < left && flight)) break;      // full, or not worth a tiny packet: the app's next ACK goes on
        emit(e, n == left ? ACK | PSH : ACK, nxt_, flight, n);
        nxt_ += (uint32_t)n;
    }
    arm(e);
}
// The oldest segment without an answer once more; nothing under way = asks for the window.
void Flow::again(Engine& e) {
    const size_t flight = nxt_ - una_, data = finSent_ && flight ? flight - 1 : flight;
    if (data) emit(e, ACK | PSH, una_, 0, std::min(data, mss_));
    else if (flight) emit(e, FIN | ACK, una_, 0, 0);
    else emit(e, ACK, una_ - 1, 0, 0);
}
void Flow::arm(Engine& e) {
    if (!(phase_ == SYN_ || nxt_ != una_ || tx_.len)) timerAt_ = 0;
    else if (!timerAt_) { timerAt_ = nowMs() + rto_; e.timer(timerAt_); }
}
// Reader thread: a lost packet, a closed window. Returns when to look again (0 = never).
int64_t Flow::tick(Engine& e, int64_t now) {
    std::unique_lock<std::mutex> l(m_, std::try_to_lock);
    if (!l) return now + 20;
    if (!timerAt_ || phase_ == DEAD) return 0;
    if (now < timerAt_) return timerAt_;
    if (now - heard_ > GONE || (phase_ == SYN_ && rto_ > 2000)) { reset(e); return 0; }
    if (phase_ == SYN_) synAck(e);
    else {
        again(e);
        rex_ = una_;                          // what was sent again got lost too
        if (nxt_ != una_) { rec_ = true; recover_ = nxt_; }      // perhaps everything under way is lost: each answer brings the next piece at once
    }
    rto_ = std::min(rto_ * 2, RTO_MAX);
    return timerAt_ = now + rto_;
}
void Flow::die(Engine& e) {
    phase_ = DEAD; timerAt_ = 0;
    if (!rxFin_ || !finAcked_) rx_.clear();   // broken off: nobody may take it for complete
    tx_.clear(); ooo_.clear();
    rd_.notify_all(); wr_.notify_all();
    e.gone(this);
}
void Flow::reset(Engine& e) { if (phase_ != DEAD) { emit(e, RST | ACK, nxt_, 0, 0); die(e); } }
bool Flow::sameSyn(uint32_t seq) { std::unique_lock<std::mutex> l(m_, std::try_to_lock); return l && phase_ == SYN_ && seq + 1 == rcvNxt_; }
void Flow::abandon(Engine& e) { std::lock_guard<std::mutex> l(m_); if (phase_ != DEAD) die(e); }

// ---------------------------------------------------------------- threads that serve it
long Flow::read(Engine& e, uint8_t* to, size_t max) {
    std::unique_lock<std::mutex> l(m_);
    for (;;) {
        finish(e);
        if (rx_.len) break;
        if (rxFin_) return 0;
        if (phase_ == DEAD || detached_) return -1;
        rd_.wait(l);
    }
    const size_t n = std::min(rx_.len, max);
    const uint8_t *x, *y; size_t nx, ny; rx_.get(0, n, x, nx, y, ny);
    memcpy(to, x, nx); if (ny) memcpy(to + nx, y, ny);
    rx_.consume(n);
    if (!ooo_.empty()) { fillHoles(); endReached(); }
    // the window was nearly closed and is open again: the app's side waits for this
    if (phase_ == OPEN && !rxFin_ && (int32_t)(adv_ - rcvNxt_) < (int32_t)(RX_MAX / 4) && rx_.space() >= RX_MAX / 2) ackDue_ = true;
    finish(e);
    return (long)n;
}
bool Flow::write(Engine& e, const uint8_t* d, size_t len) {
    while (len) {
        const size_t n = std::min(len, CHUNK);
        std::unique_lock<std::mutex> l(m_);
        for (;;) {
            finish(e);
            if (phase_ == DEAD || detached_ || finQ_) return false;
            if (tx_.space() >= n) break;
            wr_.wait(l);
        }
        tx_.push(d, n); d += n; len -= n;
        push(e); finish(e);
    }
    used_ = nowMs();
    return true;
}
void Flow::fin(Engine& e) { std::lock_guard<std::mutex> l(m_); if (phase_ != DEAD && !finQ_) { finQ_ = true; push(e); } finish(e); }
void Flow::close(Engine& e, bool hard) {
    std::lock_guard<std::mutex> l(m_);
    if (phase_ == DEAD) return;
    if (hard) { reset(e); return; }
    finQ_ = detached_ = true;
    rx_.clear(); ooo_.clear();
    push(e); finish(e);
    rd_.notify_all(); wr_.notify_all();
    if (phase_ != DEAD && finAcked_ && rxFin_) die(e);
}

// ================================================================================ engine
Engine::Engine(std::shared_ptr<Nic> nic, int mtu, OnUdp onUdp) : nic_(std::move(nic)), mtu_(mtu), onUdp_(std::move(onUdp)) {}
Engine::~Engine() { stop(); }
void Engine::start() {
    std::lock_guard<std::mutex> l(flowsM_);   // the reader waits for it in run(): readerId_ is known before anything else happens
    th_ = std::thread([this] { { std::lock_guard<std::mutex> g(flowsM_); } run(); });
    readerId_ = th_.get_id();
}
void Engine::stop() {
    std::call_once(stopOnce_, [this] {
        stopped_ = true;
        for (auto& f : all()) f->close(*this, true);
        nic_->wake();
        if (th_.joinable()) { if (th_.get_id() == std::this_thread::get_id()) th_.detach(); else th_.join(); }
        for (auto& f : all()) f->close(*this, true);       // one that came in meanwhile: its threads must not wait for ever
        { std::unique_lock<std::shared_mutex> l(nicM_); open_ = false; }
        { std::lock_guard<std::mutex> l(accM_); acc_.clear(); }
        accCv_.notify_all();
        nic_.reset();                         // nobody uses it after open_ = false
    });
}
FlowP Engine::accept() {
    std::unique_lock<std::mutex> l(accM_);
    accCv_.wait(l, [this] { return stopped_ || !acc_.empty(); });
    if (stopped_) return nullptr;
    FlowP f = acc_.front(); acc_.pop_front();
    return f;
}
// The handshake is done.
void Engine::accepted(Flow* f) {
    FlowP p;
    { std::lock_guard<std::mutex> l(flowsM_); auto i = flows_.find(f->key); if (i != flows_.end() && i->second.get() == f) p = i->second; }
    if (!p) return;
    { std::lock_guard<std::mutex> l(accM_); acc_.push_back(p); }
    accCv_.notify_one();
}
void Engine::gone(Flow* f) {
    FlowP keep;                               // its last reference may be the one in the table, and its lock is held
    std::lock_guard<std::mutex> l(flowsM_);
    auto i = flows_.find(f->key);
    if (i != flows_.end() && i->second.get() == f) { keep = i->second; flows_.erase(i); }
    if (keep) { std::lock_guard<std::mutex> g(goneM_); gone_.push_back(std::move(keep)); }
}
void Engine::timer(int64_t at) {
    int64_t d = due_;
    while (d > at && !due_.compare_exchange_weak(d, at)) {}
    if (d <= at || std::this_thread::get_id() == readerId_) return;
    std::shared_lock<std::shared_mutex> l(nicM_);
    if (open_) nic_->wake();
}
void Engine::write(const uint8_t* a, size_t na, const uint8_t* b, size_t nb, const uint8_t* c, size_t nc) {
    std::shared_lock<std::shared_mutex> l(nicM_);
    if (open_) { nic_->write(a, na, b, nb, c, nc); outN_++; }
}

void Engine::run() {
#if defined(_WIN32)
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL);      // a busy PC (a game, a browser) does not delay the packets -> steadier ping
#endif
    while (!stopped_) {
        const int64_t due = due_, now = nowMs();
        int got = 0;
        for (; got < BATCH; got++) {
            const uint8_t* p = nullptr; const long n = nic_->read(p);
            if (n < 0) {                      // the adapter is gone
                stopped_ = true;
                for (auto& f : all()) f->close(*this, true);
                { std::lock_guard<std::mutex> l(accM_); acc_.clear(); }
                accCv_.notify_all();
                return;
            }
            if (!n) break;
            in_++;
            try { input(p, (size_t)n); } catch (...) {}        // out of memory: this packet is lost, not the engine
            nic_->done(p);
        }
        for (size_t i = 0; i < touched_.size();) {             // one ACK for all that came
            if (touched_[i]->settle(*this)) { touched_[i]->touched_ = false; touched_[i] = std::move(touched_.back()); touched_.pop_back(); }
            else i++;
        }
        { std::vector<FlowP> old; std::lock_guard<std::mutex> l(goneM_); old.swap(gone_); }
        if (due <= now) {
            due_ = INT64_MAX;                 // before looking: a timer set meanwhile is not lost
            for (auto& f : all()) { const int64_t t = f->tick(*this, now); if (t) timer(std::max(t, now + 10)); }
            for (auto i = frags_.begin(); i != frags_.end();) if (now - i->second.at > 5000) i = frags_.erase(i); else ++i;
        }
        if (got == BATCH || stopped_) continue;
        const int64_t d = due_;
        nic_->wait(!touched_.empty() ? BUSY_WAIT : d == INT64_MAX ? -1 : (int)std::min<int64_t>(60000, std::max<int64_t>(0, d - nowMs())));
    }
}

void Engine::input(const uint8_t* p, size_t n) {
    if (n < 20) return;
    if (p[0] >> 4 == 6) { noV6(p, n); return; }
    const size_t ihl = (size_t)(p[0] & 15) * 4, total = (size_t)r16(p + 2);
    if (p[0] >> 4 != 4 || ihl < 20 || total < ihl || total > n) return;
    const uint32_t src = r32(p + 12), dst = r32(p + 16); const int fr = r16(p + 6);
    if (fr & 0x3fff) { Bytes d; if (reassemble(p, total, ihl, src, dst, fr, d)) packet(p, d.data(), d.size(), src, dst); return; }
    packet(p, p + ihl, total - ihl, src, dst);
}

void Engine::packet(const uint8_t* ip, const uint8_t* d, size_t n, uint32_t src, uint32_t dst) {
    if (ip[9] == P_TCP && n >= 20) tcp(d, n, src, dst);
    else if (ip[9] == P_UDP && n >= 8) udp(ip, d, n, src, dst);
    else if (ip[9] == P_ICMP && n >= 8 && d[0] == 8 && !notAHost(dst)) {      // ping: answered here (only TCP and UDP can go through the server)
        Bytes r(d, d + n); r[0] = r[2] = r[3] = 0;
        fold(sum(r.data(), n), &r[2]);
        sendIp(P_ICMP, dst, src, r.data(), n);
    }
}

// A datagram larger than the adapter's MTU comes in pieces.
bool Engine::reassemble(const uint8_t* p, size_t n, size_t ihl, uint32_t src, uint32_t dst, int fr, Bytes& out) {
    const int64_t now = nowMs();
    const FragKey k{(uint64_t)src << 32 | dst, (uint32_t)r16(p + 4) << 8 | p[9]};
    const size_t off = (size_t)(fr & 0x1fff) * 8, len = n - ihl; const bool more = fr & 0x2000;
    if (off + len > 65535 || (more && len % 8)) return false;
    if (frags_.size() >= 32 && !frags_.count(k)) {
        for (auto i = frags_.begin(); i != frags_.end();) if (now - i->second.at > 1000) i = frags_.erase(i); else ++i;
        if (frags_.size() >= 32) return false;
    }
    Frag& f = frags_[k];
    if (!f.at) { f.at = now; timer(now + 5000); }
    if (!more) f.total = (long)(off + len);
    if (f.parts.size() < 128 && !f.parts.count(off)) f.parts[off] = Bytes(p + ihl, p + n);
    size_t at = 0;
    for (auto& x : f.parts) { if (x.first != at) return false; at += x.second.size(); }
    if (f.total != (long)at) return false;
    out.reserve(at);
    for (auto& x : f.parts) out.insert(out.end(), x.second.begin(), x.second.end());
    frags_.erase(k);
    return true;
}

void Engine::tcp(const uint8_t* d, size_t n, uint32_t src, uint32_t dst) {
    const Key k{src, dst, (uint16_t)r16(d), (uint16_t)r16(d + 2)};
    const uint32_t seq = r32(d + 4), ack = r32(d + 8); const int flags = d[13] & 0x3f; const uint16_t wnd = (uint16_t)r16(d + 14);
    const size_t hl = (size_t)(d[12] >> 4) * 4;
    if (hl < 20 || hl > n) return;
    FlowP f; { std::lock_guard<std::mutex> l(flowsM_); auto i = flows_.find(k); if (i != flows_.end()) f = i->second; }
    const bool fresh = (flags & (SYN | ACK | RST)) == SYN;
    if (f) {
        if (!fresh || f->sameSyn(seq)) {
            f->deliver(*this, flags, seq, ack, wnd, d + 20, hl - 20, d + hl, n - hl);
            if (!f->touched_) { f->touched_ = true; touched_.push_back(f); }
            return;
        }
        f->abandon(*this);                    // the app uses the port again: the old connection is long gone on its side
    }
    if (!fresh || notAHost(dst) || stopped_ || isOutside(dst)) { if (!(flags & RST)) refuse(k, seq, ack, flags, n - hl); return; }
    makeRoom();
    uint8_t r[4]; randomBytes(r, 4);
    f = std::make_shared<Flow>(k, seq, wnd, r32(r), d + 20, hl - 20, mtu_);
    { std::lock_guard<std::mutex> l(flowsM_); flows_[k] = f; }
    f->answerSyn(*this);
}
// Full: the connection that has been silent the longest goes.
void Engine::makeRoom() {
    FlowP old;
    { std::lock_guard<std::mutex> l(flowsM_); if (flows_.size() < MAX_FLOWS) return; for (auto& f : flows_) if (!old || f.second->used_ < old->used_) old = f.second; }
    if (old) old->close(*this, true);
}
// Reset for a segment that belongs to no connection.
void Engine::refuse(const Key& k, uint32_t seq, uint32_t ack, int flags, size_t len) {
    uint8_t b[20] = {0}; w16(b, k.dport); w16(b + 2, k.sport);
    if (flags & ACK) { w32(b + 4, ack); b[13] = RST; }
    else { w32(b + 8, seq + (uint32_t)len + (flags & SYN ? 1 : 0) + (flags & FIN ? 1 : 0)); b[13] = RST | ACK; }
    b[12] = 5 << 4;
    checksum(b, 20, nullptr, 0, nullptr, 0, P_TCP, k.dst, k.src, b + 16);
    sendIp(P_TCP, k.dst, k.src, b, 20);
}

void Engine::udp(const uint8_t* ip, const uint8_t* d, size_t n, uint32_t src, uint32_t dst) {
    const int dport = r16(d + 2); const size_t len = (size_t)r16(d + 4);
    if (len < 8 || len > n || notAHost(dst) || isOutside(dst)) return;
    if (dport == 443) {                       // QUIC: "port unreachable", so the browser uses TCP at once instead of waiting for a timeout
        uint8_t b[36] = {3, 3}; memcpy(b + 8, ip, 20); b[8] = 0x45; memcpy(b + 28, d, 8);
        fold(sum(b, 36), b + 2);
        sendIp(P_ICMP, dst, src, b, 36);
        return;
    }
    onUdp_(Key{src, dst, (uint16_t)r16(d), (uint16_t)dport}, d + 8, len - 8);
}
void Engine::udpWrite(const Key& k, const uint8_t* d, size_t n) {
    if (n > 65507) return;
    Bytes b(8 + n); w16(b.data(), k.dport); w16(&b[2], k.sport); w16(&b[4], (uint32_t)(8 + n));
    if (n) memcpy(&b[8], d, n);
    checksum(b.data(), b.size(), nullptr, 0, nullptr, 0, P_UDP, k.dst, k.src, &b[6]);
    if (!b[6] && !b[7]) b[6] = b[7] = 0xff;
    sendIp(P_UDP, k.dst, k.src, b.data(), b.size());
}
void Engine::sendIp(int proto, uint32_t from, uint32_t to, const uint8_t* d, size_t n) {
    uint8_t h[20]; const int id = ipId_++;
    if (n + 20 <= (size_t)mtu_) { ipHeader(h, 20 + n, id, 0, proto, from, to); write(h, 20, d, n); return; }
    const size_t max = (size_t)(mtu_ - 20) & ~(size_t)7;
    for (size_t off = 0; off < n; off += max) {
        const size_t k = std::min(max, n - off);
        ipHeader(h, 20 + k, id, (off + k < n ? 0x2000 : 0) | (int)(off / 8), proto, from, to);
        write(h, 20, d + off, k);
    }
}
// IPv6 is not carried. "Unreachable" makes apps use IPv4 at once.
void Engine::noV6(const uint8_t* p, size_t n) {
    if (n < 40 || p[6] == 58 || p[24] == 0xff || std::all_of(p + 8, p + 24, [](uint8_t x) { return !x; })) return;      // never an answer to ICMPv6, multicast or an address that is still being set up
    const size_t orig = std::min<size_t>(n, 1232);
    Bytes b(48 + orig); b[0] = 0x60; w16(&b[4], (uint32_t)(8 + orig)); b[6] = 58; b[7] = 64;
    memcpy(&b[8], p + 24, 16); memcpy(&b[24], p + 8, 16);
    b[40] = 1; b[41] = p[6] == P_UDP ? 4 : 0; memcpy(&b[48], p, orig);
    uint8_t tail[8] = {0}; w16(tail + 2, (uint32_t)(8 + orig)); tail[7] = 58;
    fold(sum(&b[8], 32) + sum(tail, 8) + sum(&b[40], 8 + orig), &b[42]);
    write(b.data(), b.size());
}

}  // namespace tun
}  // namespace ajk
