// The ways to the server of the "UDP" type (Android: AjkUdp.Ports, iOS: udpways.go). A way = one of our sockets + one server port
// (slot << 16 | port), and for a network each is a UDP connection of its own. Networks limit them in opposite manners, and an app cannot
// ask which one applies:
//   - some cut every way after a little data (seen: some 100 KB) or time. A way must be left before that, for a new one;
//   - some allow only a few ways and drop the packets of all further ones. Then those that work must be kept;
//   - some end every way after a few packets: then each packet takes a new one ("spray").
//
// So: new ways are tested with a tiny packet first, and a way is given up only when a tested one is ready to replace it. How much a way may
// carry is learned: it is doubled while ways survive, and set below what one had carried when the network cut it. Every packet takes the
// next way. All of it is guarded by the link's lock.
#pragma once
#include "udplook.h"
#include "udpsession.h"
#include <atomic>
#include <mutex>
#include <set>

namespace ajk {
namespace udp {

int64_t nowUs();                              // steady clock, microseconds, never near 0
int rndInt(int n);                            // 0 .. n - 1

// way -> how it looks, for ways that do not go plain; also read by the receiving threads
class Looks {
public:
    LookPathP get(int way) const { if (!n_) return nullptr; std::lock_guard<std::mutex> l(m_); auto i = a_.find(way); return i == a_.end() ? nullptr : i->second; }
    void put(int way, LookPathP p) { std::lock_guard<std::mutex> l(m_); a_[way] = std::move(p); n_ = (int)a_.size(); }
    void drop(int way) { std::lock_guard<std::mutex> l(m_); a_.erase(way); n_ = (int)a_.size(); }
    void clear() { std::lock_guard<std::mutex> l(m_); a_.clear(); n_ = 0; }
    template <class F> void keep(F f) { std::lock_guard<std::mutex> l(m_); for (auto i = a_.begin(); i != a_.end();) if (f(i->first)) ++i; else i = a_.erase(i); n_ = (int)a_.size(); }
    int size() const { return n_; }
private:
    mutable std::mutex m_; std::unordered_map<int, LookPathP> a_; std::atomic<int> n_{0};
};

struct Way {
    int id = 0; int64_t born = 0, bytes = 0; bool trial = false;
    int64_t rx = 0, rxAt = 0;                 // packets that had come in on all ways when one came on this one
    int tx = 0;                               // ... and packets sent here since
    int64_t part = 0;                         // of the first ways each may carry a different part, so they do not all end at once
};
using WayP = std::shared_ptr<Way>;

class Ways : public PortWatch {
public:
    static constexpr int SOCKETS = 4;
    Ways(int lo, int hi, int64_t now, Looks& looks);
    void result(int way, bool arrived) override;

    void setDirect(int a, int b);
    LookPathP path(int way);                  // null = plain
    void adopt(int k, int64_t now);           // this look gets through: back to a few ways that are used again
    void seed(int way, int64_t now) { if (find(way) < 0 && live(way) && has(way & 0xffff)) good.push_back(start(way, now)); }      // it was just proven
    static bool lookKnown();                  // what gets through on this network is known
    void lookFine(int64_t now);               // plain packets do
    void many(int q, int64_t now);            // a new way for every packet from now on
    void told(int a, int b);
    int renew(int k);                         // socket number k was replaced: its new number
    bool has(int port) const { return port >= lo && port < lo + n; }
    int any() const { return dn > 0 ? dlo + rndInt(dn) : lo + rndInt(n); }
    void forget();                            // not sure any more (another network, or silence): the old ways are asked first, with a few new ones
    void dropSlot(int s);
    int next(int64_t now);
    int test(int64_t now);                    // a way to try now with a small packet, or -1. Call until -1
    void heard(int way, int bytes, int64_t now);
    void sentOn(int way, int bytes, int64_t now);
    void rest();
    void proven(int way, int64_t now);
    void begin(int64_t now);
    void over(bool silent, int64_t now);
    static void strike();                     // a login got no answer
    void elsewhere(int64_t now) { begun_ = now; before0_ = came_; began_ = 0; trialAt = looksAt = 0; }
    bool asked(int q, int64_t now);
    void left(int pool, int64_t now) { upAt(now); have_ = pool + sum(ups_, rtt); }
    void gave(int64_t now) { upAt(now); downs_[now / SLICE % 64]++; busyAt_ = now; }
    int lack(bool asks, int64_t lastRx, int64_t now);

    int lo, n, dlo = 0, dn = 0;               // d..: ports of a large range that have a socket of their own at the server, used first. dn = 0: none
    bool echo = false;                        // the server answers a test on its way: only then a way counts as working
    int spray = 0;                            // a new way for every packet; so many answers may come on each. 0 = no
    int64_t noSpray = 0;
    int slot[SOCKETS] = {0, 0, 0, 0};         // numbers of the sockets in use; one that is replaced gets a new one
    std::vector<WayP> good;
    int64_t rtt = 100000;
    bool exhausted = false;                   // no unused way left on the sockets there are
    int look = 0;                             // what new ways look like
    int64_t trialAt = 0, looksAt = 0;         // until looksAt the looks are not tried again
    int checks = 0, alarms = 0;               // checks of plain ways that failed, and times the server said that ways end early
    int64_t budget; int rolled = 0;
    static void forgetNetwork();              // tests: as if nothing had ever been learned

private:
    static constexpr int64_t LEAST = 12 << 10, FIRST = 32 << 10, MOST = 4096 << 10, OLD = 30000000, SLICE = 10000, HOUR = 3600000000LL;
    struct Spare { int way; int64_t at; };
    struct Miss { int64_t n = 0, hits = 0, at = 0; };
    int64_t directOk_ = 0, begun_ = 0, before0_ = 0, began_ = 0, came_ = 0; int nextSlot_ = 0;
    std::deque<Spare> spare_, tests_;         // tested, not in use yet / being tested, oldest first
    std::set<int> used_; std::deque<int> usedQ_; std::vector<int> before_;
    int cand_[SOCKETS] = {0, 0, 0, 0}; int64_t candAt_ = 0, nextTest_ = 0, wait_ = 500000; int failedN_ = 0; double luck_ = 1;
    std::unordered_map<int, Miss> misses_; std::unordered_map<int, int64_t> bad_; int64_t hits_ = 0; int turn_ = 0;
    int64_t cut_ = NEVER, cutUntil_ = 0, cutWait_ = 60000000; WayP trial_;
    double rate_ = 0; int64_t rateAt_ = 0, rateB_ = 0, age_ = OLD; int usual_ = 0;
    Looks& looks_; int looksN_ = 0; int64_t adoptedAt_ = 0; bool news_ = false;
    double allowed_ = 0; int64_t allowedAt_ = 0;
    int ups_[64] = {}, downs_[64] = {}; int64_t slice_ = 0, got_ = 0, busyAt_ = 0; int have_ = 0; int64_t filledAt_ = 0, doubtAt_ = 0;

    bool right(int way) const { auto x = looks_.get(way); return (x ? x->look : 0) == look; }
    void clearWays() { good.clear(); spare_.clear(); tests_.clear(); misses_.clear(); }
    bool direct(int way) const { const int p = way & 0xffff; return dn == 0 || (p >= dlo && p < dlo + dn); }
    bool live(int way) const { for (int s : slot) if (s == way >> 16) return true; return false; }
    bool known(int way) const { if (find(way) >= 0) return true; for (auto& x : spare_) if (x.way == way) return true; return false; }
    int find(int way) const { for (size_t i = 0; i < good.size(); i++) if (good[i]->id == way) return (int)i; return -1; }
    int testing(int way) const { for (size_t i = 0; i < tests_.size(); i++) if (tests_[i].way == way) return (int)i; return -1; }
    bool untest(int way) { const int i = testing(way); if (i >= 0) tests_.erase(tests_.begin() + i); return i >= 0; }
    int fresh(int k, int64_t now);
    int want() const;
    void leave(const WayP& x);
    bool mayTry(int64_t now) const { return budget < MOST && (now >= cutUntil_ || budget * 2 < cut_ / 10 * 4); }
    WayP start(int way, int64_t now);
    bool spent(const Way& x, int64_t now, int64_t part) const;
    void failed(int64_t now, int port);
    void count(Way& x, int bytes, int64_t now);
    void tick(int64_t now);
    void ended(WayP x, int64_t now);
    void full(int64_t now);
    int allow(int want, int64_t now);
    void upAt(int64_t now);
    int sum(const int (&a)[64], int64_t us) const;
};

}  // namespace udp
}  // namespace ajk
