// Keeps the internet working while the VPN is on, whatever the PC's network does (like NetGuard.java on the phone). After a network
// change, or when nothing comes back any more, the old connections are cut and the server is asked for a real answer from the
// internet, again and again, until there is one. Before, a change cut the connections once and hoped: when the new network was not
// ready in that moment, only disconnecting and connecting the VPN helped.
#pragma once
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>

namespace ajk {

class NetGuard : public std::enable_shared_from_this<NetGuard> {
public:
    std::function<int64_t()> up, down;       // through the server; up also grows when an app only asks for a connection
    std::function<bool()> failing;           // connections or lookups keep failing right now
    std::function<bool()> online;            // the PC has a network
    std::function<bool(int ms)> check;       // a real answer from the internet through the server
    std::function<void()> reset;             // cut everything opened before, open anew
    std::function<bool()> busy;              // the first check after connecting still runs: only network changes count
    std::function<void()> dead;              // online, and no answer after several tries (Smart connect: another server)
    static constexpr int CHECK_MS = 6000;

    void start();                            // owned by a shared_ptr; its thread ends soon after stop()
    void stop();
    void change();                           // another network. Never blocks, every call counts, also during a recovery
    void poke();                             // look now: the same network came back
    bool recovering() const { return recovering_; }
    bool changed() const { std::lock_guard<std::mutex> l(m_); return changed_; }
    bool alive() const { std::lock_guard<std::mutex> l(m_); return !over_; }
private:
    void loop();
    void recover(bool failedBefore);         // failedBefore: the server has just left a question unanswered
    void pause(int ms);                      // ends early for change / poke / stop
    bool takeChange();
    mutable std::mutex m_; std::condition_variable cv_;
    bool over_ = false, changed_ = false, poked_ = false, wake_ = false;
    std::atomic<bool> recovering_{false};
};

}  // namespace ajk
