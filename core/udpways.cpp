#include "udpways.h"
#include <algorithm>
#include <chrono>
#include <cmath>
#include <random>

namespace ajk {
namespace udp {

int64_t nowUs() {
    static const auto t0 = std::chrono::steady_clock::now();
    return std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - t0).count() + 1000000000;
}
int rndInt(int n) {
    thread_local std::mt19937 g{std::random_device{}()};
    return n <= 1 ? 0 : (int)(g() % (unsigned)n);
}

namespace {
constexpr int SPAN = 10, SPANS = 30, NEW_IN_5_MIN = 60000;
// What earlier sessions learned about the network, for the next one.
struct Memory {
    std::mutex m;
    int strikes = 0;                                                       // sessions and logins in a row that ended because nothing came back
    bool hasLast = false, hasSpray = false, hasLook = false, hasZone = false;
    int64_t cut = 0, age = 0, lastAt = 0;
    int spray = 0; int64_t sprayAt = 0;                                    // this network ends every way after a few packets
    int look = 0; int64_t lookAt = 0;                                      // look that the network lets through
    int zone[4] = {0, 0, 0, 0};                                            // lo, n, dlo, dn as a server said last
    int made[SPANS] = {}; int64_t span = 0; double pace = 0; int64_t paceAt = 0;      // new ways lately; learned: so many per second in the long run, 0 = not yet
};
Memory& mem() { static Memory* m = new Memory; return *m; }                // never destroyed: threads may outlive main()
using Lock = std::lock_guard<std::mutex>;
// Large range: ports that networks and servers most often leave open; one of them is always among the first tried.
const int USUAL[] = {443, 20000, 4500, 3478, 8443, 500, 123};

// Counts new ways and returns how many there were within five minutes. Networks remember every way for minutes and have room for only so
// many: then nothing at all gets through for a long time. m is locked.
int made(Memory& m, int add, int64_t now) {
    const int64_t s = now / 1000000 / SPAN;
    for (int64_t i = std::max(m.span + 1, s - SPANS + 1); i <= s; i++) m.made[i % SPANS] = 0;
    m.span = std::max(m.span, s);
    m.made[m.span % SPANS] += add;
    int n = 0; for (int x : m.made) n += x;
    return n;
}
}  // namespace

void Ways::forgetNetwork() {
    Memory& m = mem(); Lock l(m.m);
    m.strikes = 0; m.hasLast = m.hasSpray = m.hasLook = m.hasZone = false; std::fill(m.made, m.made + SPANS, 0); m.pace = 0;
}

Ways::Ways(int a, int b, int64_t now, Looks& looks) : lo(a), n(b - a + 1), budget(FIRST), looks_(looks) {
    if (n > 2000) setDirect(std::max(a, 20000), std::min(b, 21999));
    Memory& m = mem(); Lock l(m.m);
    if (m.hasLast && now - m.lastAt < HOUR / 2) {
        cut_ = m.cut; age_ = m.age;
        if (cut_ < NEVER) { budget = std::max(LEAST, std::min(FIRST, cut_ * 4 / 10)); cutUntil_ = now + cutWait_; }
    }
}

void Ways::setDirect(int a, int b) { if (a >= lo && b < lo + n && b - a >= 63) { dlo = a; dn = b - a + 1; } else dn = 0; }

LookPathP Ways::path(int way) {
    if (auto x = looks_.get(way)) return x;
    if (look > 0 && spray == 0 && testing(way) >= 0) {
        if (++looksN_ > 3000) { looks_.keep([this](int k) { return known(k) || testing(k) >= 0; }); looksN_ = looks_.size(); }
        auto x = std::make_shared<LookPath>(look);
        looks_.put(way, x);
        return x;
    }
    return nullptr;
}

void Ways::adopt(int k, int64_t now) {
    look = k; spray = 0;
    { Memory& m = mem(); Lock l(m.m); m.hasLook = true; m.look = k; m.lookAt = now; m.hasSpray = m.hasLast = false; }
    clearWays(); trial_ = nullptr;
    budget = FIRST; cut_ = NEVER; age_ = OLD;
    begun_ = now; before0_ = came_; began_ = 0; adoptedAt_ = now;
}

bool Ways::lookKnown() { Memory& m = mem(); Lock l(m.m); return m.hasLook; }
void Ways::lookFine(int64_t now) { Memory& m = mem(); Lock l(m.m); m.hasLook = true; m.look = 0; m.lookAt = now; }

void Ways::many(int q, int64_t now) {
    clearWays(); got_ = 0; spray = q;
    Memory& m = mem(); Lock l(m.m); m.hasSpray = true; m.spray = q; m.sprayAt = now;
}

void Ways::told(int a, int b) {
    const int was = dn > 0 ? dlo : 0;
    setDirect(a, b);
    { Memory& m = mem(); Lock l(m.m); m.hasZone = true; m.zone[0] = lo; m.zone[1] = n; m.zone[2] = dlo; m.zone[3] = dn; }
    news_ = dn > 0 && dlo != was;                                          // told only now: this login began on other ports
}

int Ways::renew(int k) {
    nextSlot_ = nextSlot_ % 32000 + 1;
    exhausted = false; candAt_ = 0;
    return slot[k] = nextSlot_;
}

int Ways::fresh(int k, int64_t now) {
    for (int i = 0; i < 60; i++) {
        if (k < 0 || i > 20) k = rndInt(SOCKETS);
        const int port = any(), way = slot[k] << 16 | port;
        auto b = bad_.find(port);
        if ((b == bad_.end() || b->second < now) && !used_.count(way) && testing(way) < 0 && !known(way)) return way;
    }
    exhausted = true;
    return -1;
}

void Ways::forget() {
    // all at once silent: a dead spot, or each had what the network allows. Believing the second costs little: it grows again
    int64_t most = 0; for (auto& x : good) most = std::max(most, x->bytes);
    if (most >= 8 << 10) budget = std::max(LEAST, std::min(budget, most / 2));
    if (good.size() + spare_.size() > 0) {
        const size_t k = std::min<size_t>(8, good.size() + spare_.size());
        std::vector<int> b;
        for (auto& x : spare_) if (b.size() < k / 2 || (good.empty() && b.size() < k)) b.push_back(x.way);
        for (size_t i = good.size(); i-- > 0 && b.size() < k;) b.push_back(good[i]->id);
        before_ = b;
    }
    clearWays(); bad_.clear(); trial_ = nullptr;
    failedN_ = 0; luck_ = 1; wait_ = 500000; nextTest_ = candAt_ = 0;
}

void Ways::dropSlot(int s) {
    auto gone = [s](int way) { return way >> 16 == s; };
    good.erase(std::remove_if(good.begin(), good.end(), [&](const WayP& x) { return gone(x->id); }), good.end());
    for (auto* l : {&spare_, &tests_}) l->erase(std::remove_if(l->begin(), l->end(), [&](const Spare& x) { return gone(x.way); }), l->end());
    before_.erase(std::remove_if(before_.begin(), before_.end(), gone), before_.end());
    candAt_ = 0;
}

int Ways::want() const {
    // what is under way when a way is left still arrives there: enough ways that this is a small part of what one may carry
    const int least = budget < 512 << 10 ? 8 : SOCKETS;
    return std::max(least, std::min(32, (int)(rate_ * (double)(rtt + 60000) / 1e6 * 2 / (double)budget)));
}

void Ways::leave(const WayP& x) {
    if (used_.insert(x->id).second) {
        usedQ_.push_back(x->id);
        if (usedQ_.size() > 4000) { used_.erase(usedQ_.front()); usedQ_.pop_front(); }
    }
    misses_.erase(x->id);
    if (x == trial_) trial_ = nullptr;
}

WayP Ways::start(int way, int64_t now) {
    auto x = std::make_shared<Way>();
    x->id = way; x->born = x->rxAt = now; x->rx = came_; x->part = 4;
    began_++;
    if (!direct(way) || !right(way)) x->part = 0;                          // only until a direct one is there
    else if (!trial_ && mayTry(now)) { trial_ = x; x->trial = true; }
    return x;
}

bool Ways::spent(const Way& x, int64_t now, int64_t part) const {
    const int64_t most = x.trial ? 4 * budget : budget * x.part / 4, age = part > 1 ? age_ * 3 / 5 : age_;
    return x.bytes >= most / part || now - x.born > age || !live(x.id);
}

int Ways::next(int64_t now) {
    turn_ = (turn_ + 1) & 0xffffff;
    if (spray > 0) {
        upAt(now); ups_[now / SLICE % 64]++; have_++; filledAt_ = now;
        { Memory& m = mem(); Lock l(m.m); made(m, 1, now); }
        return slot[rndInt(SOCKETS)] << 16 | (lo + rndInt(n));
    }
    if (!good.empty()) {
        const size_t i = (size_t)turn_ % good.size();
        WayP x = good[i];
        if (spent(*x, now, 1)) {
            while (!spare_.empty() && now - spare_.front().at > 15000000) spare_.pop_front();     // tested too long ago
            if (!spare_.empty()) {
                const Spare s = spare_.front(); spare_.pop_front();
                leave(x); rolled++;
                good[i] = x = start(s.way, now);
            } else if ((int)good.size() > want() && live(good[(i + 1) % good.size()]->id)) {
                leave(x);
                good.erase(good.begin() + (long)i);
                x = good[i % good.size()];
            }
        }
        return x->id;
    }
    if (now > candAt_) {
        for (int i = 0; i < SOCKETS; i++) {
            int c = fresh(i, now);
            if (c < 0 || (dn > 0 && i < SOCKETS / 2)) c = slot[i] << 16 | (lo + rndInt(n));       // should the direct ones be closed
            cand_[i] = c;
        }
        if (n > 2000 && (++usual_ % 2 == 0 || dn == 0)) {
            const int u = USUAL[usual_ / 2 % 7];
            if (has(u)) cand_[0] = slot[0] << 16 | u;
        }
        candAt_ = now + 1000000;
    }
    if (!before_.empty()) return turn_ & 1 ? cand_[(turn_ >> 1) % SOCKETS] : before_[(size_t)(turn_ >> 1) % before_.size()];
    return cand_[turn_ % SOCKETS];
}

int Ways::test(int64_t now) {
    if (good.empty() || spray > 0) return -1;
    while (!tests_.empty() && now >= tests_.front().at + 1000000 + 2 * rtt) { const int way = tests_.front().way; tests_.pop_front(); failed(now, way & 0xffff); }
    if (now < nextTest_) return -1;
    int need = want() - (int)good.size() - (int)spare_.size();
    for (auto& x : good) if (spent(*x, now, 3)) need++;
    need = std::max(need, (budget < 512 << 10 ? 6 : 2) - (int)spare_.size());
    if (need <= 0) return -1;
    // after many failures in a row: one at a time, and seldom
    const int most = failedN_ < 24 ? std::min(48, (int)std::ceil(need / std::max(luck_, .2))) : 1;
    if ((int)tests_.size() >= most) return -1;
    const int way = fresh(-1, now);
    if (way >= 0) tests_.push_back({way, now});
    return way;
}

void Ways::failed(int64_t now, int port) {
    luck_ *= .9;
    if (n > 1 && port >= 0) { if (bad_.size() > 5000) bad_.clear(); bad_[port] = now + 60000000; }
    failedN_++;
    if (failedN_ >= 24 && dn > 0 && now > directOk_ + 30000000) { dn = 0; failedN_ = 0; luck_ = 1; return; }      // closed on the way: then the rest of the range
    if (failedN_ >= 24) { nextTest_ = now + wait_; wait_ = std::min<int64_t>(60000000, wait_ * 2); }
}

void Ways::heard(int way, int bytes, int64_t now) {
    if (way < 0) return;
    came_++;
    if (spray > 0) { got_++; return; }
    const int i = find(way);
    if (i >= 0) { Way& x = *good[(size_t)i]; x.rx = came_; x.rxAt = now; x.tx = 0; count(x, bytes, now); return; }
    if (good.empty() || testing(way) >= 0) proven(way, now);
}

void Ways::sentOn(int way, int bytes, int64_t now) {
    const int i = find(way);
    if (i >= 0) {
        WayP x = good[(size_t)i];
        x->bytes += bytes; x->tx++;
        // it takes our packets, and all others get answers but this one: closed in the other direction
        if (echo && x->tx >= 6 && came_ - x->rx > (int64_t)std::max<size_t>(24, 8 * good.size()) && now > x->rxAt + 2 * rtt + 200000 && good.size() > 1) ended(x, now);
    }
    rateB_ += bytes;
    tick(now);
}

void Ways::count(Way& x, int bytes, int64_t now) {
    x.bytes += bytes; rateB_ += bytes;
    if (x.bytes >= 4 * budget && budget < MOST) {                           // it still works: twice that is safe, with room for what is under way
        if (mayTry(now)) { budget *= 2; if (budget > cut_) cut_ = NEVER; }
        if (trial_) trial_->trial = false;
        trial_ = nullptr;
    }
}

// Nothing going on: the newest few ways are enough to keep open.
void Ways::rest() {
    rate_ = 0;
    while (good.size() > SOCKETS) { leave(good.front()); good.erase(good.begin()); }
    while (spare_.size() > SOCKETS) spare_.pop_front();
}

void Ways::tick(int64_t now) {
    if (now - rateAt_ < 200000) return;
    const double r = (double)rateB_ * 1e6 / (double)(now - rateAt_);
    rate_ = r > rate_ ? r : rate_ * .7 + r * .3;
    rateAt_ = now; rateB_ = 0;
}

void Ways::proven(int way, int64_t now) {
    if (!has(way & 0xffff) || !live(way)) return;
    misses_.erase(way);
    const bool tested = untest(way);
    if (dn > 0 && direct(way)) directOk_ = now;
    if (tested) { failedN_ = 0; wait_ = 500000; luck_ = luck_ * .9 + .1; }
    if (known(way) || (used_.count(way) && !good.empty())) return;
    if ((int)good.size() < want()) {
        WayP x = start(way, now);
        if (!x->trial && x->part > 0) x->part = 1 + (int64_t)(good.size() % 4);
        good.push_back(x);
    } else if (tested && spare_.size() < 48) spare_.push_back({way, now});
}

// Used, then nothing got through any more while the others work.
void Ways::ended(WayP x, int64_t now) {
    auto note = [&] { Memory& m = mem(); Lock l(m.m); m.hasLast = true; m.cut = cut_; m.age = age_; m.lastAt = now; };
    if (x->bytes < budget / 4 && now - x->born > 1500000) {                 // hardly used and ended all the same: a matter of time
        age_ = std::max<int64_t>(1000000, std::min(age_, (now - x->born) * 6 / 10));
        note();
    } else if (x->bytes >= 8 << 10) {                                       // the network cut it
        cut_ = std::min(cut_, x->bytes);
        budget = std::max(LEAST, std::min(budget, cut_ * 4 / 10));
        cutUntil_ = now + cutWait_; cutWait_ = std::min<int64_t>(600000000, cutWait_ * 2);
        note();
    } else if (n > 1) bad_[x->id & 0xffff] = now + 60000000;
    leave(x);
    const int i = find(x->id);
    if (i >= 0) good.erase(good.begin() + i);
    nextTest_ = std::min(nextTest_, now + 200000);
}

// The login's packets go to a few tested ways in turn, another port for each, and the ways are used again: a network's table of
// connections is not filled. Where every way ends after a few packets the server says so, and each packet takes a new way. After a session
// or login that got nothing back the other manner is tried.
void Ways::begin(int64_t now) {
    begun_ = now; before0_ = came_; began_ = 0;
    looks_.clear(); looksN_ = 0;
    Memory& m = mem(); Lock l(m.m);
    if (m.hasZone && m.zone[0] == lo && m.zone[1] == n) { dlo = m.zone[2]; dn = m.zone[3]; }      // also when they were given up: another try
    look = m.hasLook && now - m.lookAt < 24 * HOUR ? m.look : 0;
    const bool every = m.hasSpray && now - m.sprayAt < 6 * HOUR;
    spray = n >= 16 && every == (m.strikes % 2 == 0) ? (m.hasSpray ? m.spray : 2) : 0;
    if (spray > 0 && !every) trialAt = std::min(trialAt, now + 1000000);      // only a guess after silence (a server restart looks the same): soon checked, not after the pause of the last check
}

void Ways::strike() { Memory& m = mem(); Lock l(m.m); m.strikes++; }
void Ways::over(bool silent, int64_t now) {
    if (silent) full(now);
    Memory& m = mem(); Lock l(m.m);
    if (now - begun_ > 20000000) { m.strikes = 0; if (spray == 0) m.hasSpray = false; }
    else if (silent && look > 0) m.hasLook = false;                         // it may not get through any more
    else if (silent && !news_) m.strikes++;
    news_ = false;
}

// Silence after very many ways: probably that was too much. Less from now on.
void Ways::full(int64_t now) {
    Memory& m = mem(); Lock l(m.m);
    const int k = made(m, 0, now);
    if (spray == 0 || k < 3000 || now < m.paceAt - 20000000) return;
    // nobody says how many fit and how long each is kept; most often it is minutes
    m.pace = m.pace == 0 ? std::max(100.0, k / 60.0) : std::max(30.0, m.pace * .6);
    m.paceAt = now + 60000000;
    allowed_ = 0;
}

// So many new ways may be opened now: fast at first, slower the more there are.
int Ways::allow(int want, int64_t now) {
    {
        Memory& m = mem(); Lock l(m.m);
        double rate = std::max(NEW_IN_5_MIN / 300.0, (NEW_IN_5_MIN - made(m, 0, now)) / 10.0);
        if (m.pace > 0) {
            rate = std::min(rate, m.pace);
            if (now > m.paceAt) { m.pace *= 1.1; m.paceAt = now + 15000000; }                    // all well for a while
        }
        allowed_ = std::min(256.0, allowed_ + (double)std::min<int64_t>(1000000, now - allowedAt_) / 1e6 * rate);
    }
    allowedAt_ = now;
    const int k = (int)std::min((double)want, allowed_);
    allowed_ -= k;
    return k;
}

// The server says how many packets of a way arrive. True = something changed.
bool Ways::asked(int q, int64_t now) {
    // ways that carry this much are good enough (it may have seen a dead spot); and right after the other manner failed, wait
    if (look > 0 && now < adoptedAt_ + 3000000) return false;
    Memory& m = mem(); Lock l(m.m);
    if (spray == 0 && (came_ - before0_ > 40 * (began_ + 2) || (m.strikes % 2 == 1 && now < begun_ + 4000000))) return false;
    if (n < 16 || q == 0 || q == 255 || now < noSpray || q == spray) return false;
    if (spray == 0) {
        clearWays(); got_ = 0;
        if (look > 0) { look = 0; looks_.clear(); trialAt = now; }          // it did not stay so
        m.hasLook = false;
    }
    spray = q; m.hasSpray = true; m.spray = q; m.sprayAt = now;
    return true;
}

// ---- a new way for every packet, and only a few answers on each: the server must have enough unused ways at any time

void Ways::upAt(int64_t now) {
    const int64_t s = now / SLICE;
    for (int64_t i = std::max(slice_ + 1, s - 63); i <= s; i++) ups_[i % 64] = downs_[i % 64] = 0;
    slice_ = std::max(slice_, s);
}
int Ways::sum(const int (&a)[64], int64_t us) const {
    int r = 0;
    for (int64_t i = 0, k = std::min<int64_t>(63, us / SLICE + 1); i < k; i++) r += a[(slice_ - i + 64 * 4) % 64];
    return r;
}

// How many packets to send that are nothing but a way.
int Ways::lack(bool asks, int64_t lastRx, int64_t now) {
    if (spray == 0) return 0;
    upAt(now);
    if (asks) busyAt_ = now;
    const bool busy = now - busyAt_ < 1000000;
    if (now - filledAt_ > 8000000) have_ = 0;                               // forgotten on the way by now
    // asked for something and nothing comes: the answers may have used up the ways and got lost
    const int64_t t = 3 * rtt + 100000;
    if (busy && now - lastRx > t && now - doubtAt_ > t) { doubtAt_ = now; have_ = 0; }
    // what comes in one round trip, four times: the speed may double within the next one
    const int w = busy ? std::min(4000, 64 + 4 * sum(downs_, rtt + 20000) / std::max(1, spray)) : 4;
    return allow(std::max(0, std::min(64, w - have_)), now);
}

void Ways::result(int way, bool arrived) {
    if (spray > 0) return;
    const int64_t now = nowUs();
    if (arrived) {
        hits_++;
        misses_.erase(way);
        if (!echo && (good.empty() || testing(way) >= 0)) proven(way, now);
        return;
    }
    if (untest(way)) { failed(now, way & 0xffff); return; }
    const int i = find(way);
    if (i < 0) return;
    auto r = misses_.emplace(way, Miss{});
    Miss& m = r.first->second;
    if (r.second) { m.hits = hits_; m.at = now; }
    // the others get through and this one stopped. The last one always stays.
    if (++m.n >= 3 && now > m.at + 150000 && hits_ >= m.hits + 2 && good.size() > 1) ended(good[(size_t)i], now);
}

}  // namespace udp
}  // namespace ajk
