// DNS through the tunnel: one open UDP association per resolver, a cache that follows the records' TTL, and equal questions asked
// once. Before, every lookup opened a tunnel of its own (TCP + TLS + WebSocket + login = 4-5 round trips) and waited up to 6 s for
// a resolver that did not answer.
#pragma once
#include "ajk.h"
#include <condition_variable>
#include <deque>
#include <functional>
#include <map>
#include <unordered_map>

namespace ajk {

class DnsProxy : public std::enable_shared_from_this<DnsProxy> {
public:
    using Reply = std::function<void(const Bytes&)>;                 // called once, on any thread; never after a timeout
    using ClientOf = std::function<std::shared_ptr<Client>()>;       // the client of the server in use right now
    static std::shared_ptr<DnsProxy> make(ClientOf c);
    void query(const Bytes& q, Reply r);
    void warm();                                                     // the tunnels are open before the first question
    bool failing() const { return failed_ >= 3; }                    // several lookups in a row without any answer
    void reset(bool otherServer = false);                                                    // another network / server: new tunnels, questions asked again
    void stop();
    uint64_t bytesUp() const { return up_; }
    uint64_t bytesDown() const { return down_; }
private:
    explicit DnsProxy(ClientOf c) : client_(std::move(c)) {}
    struct Waiter { uint8_t id0, id1; Reply r; };
    struct Ask {
        Bytes q; std::string key; std::vector<Waiter> who;           // who empty = refresh of an old cache entry
        int64_t at = 0, sentAt = 0; bool hedged = false, again = false, tcp = false; int resets = 0;
    };
    struct Chan { TunnelPtr t; bool opening = false; int64_t lastRx = 0, lastTx = 0, failedAt = 0, openAt = 0; std::deque<Bytes> out; int gen = 0; };
    struct Hit { Bytes r; int64_t at, expire, stale; };
    void loop();
    void openChan(int i, int gen);
    void sendOn(int i, Bytes q);                                     // caller holds m_
    void dropChan(int i);                                            // caller holds m_
    void answer(const Bytes& r, bool viaTcp);
    void overTcp(uint16_t id, Bytes q);
    ClientOf client_;
    std::mutex m_; std::condition_variable cv_;
    bool stopped_ = false; int64_t lastAsk_ = 0;
    std::map<uint16_t, std::shared_ptr<Ask>> asks_;                  // by the id used in the tunnel
    std::unordered_map<std::string, uint16_t> byKey_;
    std::unordered_map<std::string, Hit> cache_;
    Chan ch_[2] = {};
    std::atomic<uint64_t> up_{0}, down_{0};
    std::atomic<int> failed_{0};
};

}  // namespace ajk
