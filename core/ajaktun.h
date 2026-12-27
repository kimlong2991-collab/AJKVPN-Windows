// AJKTUN: our own TUN engine (Android: rust/ajaktun). One thread reads the VPN adapter, answers for every TCP connection itself and hands the
// content to the program's threads. No SOCKS5, no local sockets, no second program: a packet goes from the adapter to the thread that
// encrypts it. It took the place of hev-socks5-tunnel.exe / tun2socks.exe.
#pragma once
#include "crypto.h"
#include "net.h"
#include <atomic>
#include <condition_variable>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <shared_mutex>
#include <thread>
#include <unordered_map>
#include <vector>

namespace ajk {
namespace tun {

// The adapter: Wintun (app/tunmode.cpp), or a TUN device of Linux in the tests.
class Nic {
public:
    virtual ~Nic() {}
    // the next packet, 0 = none now, <0 = the adapter is gone. `p` stays valid until done().
    virtual long read(const uint8_t*& p) = 0;
    virtual void done(const uint8_t*) {}
    virtual void wait(int ms) = 0;                               // until there may be a packet, wake() or ms are over; <0 = no limit
    virtual void wake() = 0;
    virtual void write(const uint8_t* a, size_t na, const uint8_t* b, size_t nb, const uint8_t* c, size_t nc) = 0;       // one packet, any thread
};

struct Key {
    uint32_t src, dst; uint16_t sport, dport;
    bool operator==(const Key& o) const { return src == o.src && dst == o.dst && sport == o.sport && dport == o.dport; }
};
struct KeyHash { size_t operator()(const Key& k) const { uint64_t x = ((uint64_t)k.src << 32 | k.dst) * 0x9E3779B97F4A7C15ull ^ ((uint64_t)k.sport << 16 | k.dport) * 0xC2B2AE3D27D4EB4Full; return (size_t)(x ^ x >> 29); } };
std::string ipText(uint32_t ip);

class Engine;

// One TCP connection of an app, ended here: Windows' own TCP is the other side, one memory copy away. There is no real network in between,
// so there is no congestion control; what matters is never to lose a byte and never to hold up another connection.
//
// Locking: the reader thread never waits for a connection. When another thread is busy with one (copying a download into packets), the
// reader leaves the segment in `inbox_` and goes on with the next packet, so a game's packets do not wait behind a download.
class Flow {
public:
    Flow(const Key& key, uint32_t seq, uint16_t wnd, uint32_t iss, const uint8_t* opts, size_t nOpts, int mtu);
    const Key key;

    // threads that serve it
    long read(Engine& e, uint8_t* to, size_t max);               // >0 bytes, 0 = the app has finished, <0 = broken off
    bool write(Engine& e, const uint8_t* d, size_t n);           // waits while the app does not read. False = the connection is gone
    void fin(Engine& e);                                         // the server has sent everything
    void close(Engine& e, bool hard);                            // hard: a reset, the app sees a broken connection and connects again at once

private:
    friend class Engine;
    static constexpr size_t RX_MAX = 256 << 10, TX_MAX = 1024 << 10, CHUNK = 64 << 10;
    static constexpr int WS = 4;                                 // our window scale
    static constexpr int64_t RTO = 120, RTO_MAX = 5000, GONE = 90000;      // silent for GONE while something waits = the app's side is gone
    enum { SYN_, OPEN, DEAD };
    struct Seg { int flags; uint32_t seq, ack; uint16_t wnd; Bytes opts, data; };
    struct Ring {                                                // starts small and grows: a quiet connection costs a few KB
        size_t max; std::vector<uint8_t> b; size_t head = 0, len = 0;
        explicit Ring(size_t m) : max(m) {}
        size_t space() const { return max - len; }
        void push(const uint8_t* d, size_t n);
        void get(size_t off, size_t n, const uint8_t*& x, size_t& nx, const uint8_t*& y, size_t& ny) const;
        void consume(size_t n) { len -= n; head = len ? (head + n) & (b.size() - 1) : 0; }
        void clear() { std::vector<uint8_t>().swap(b); head = len = 0; }
    };
    std::mutex m_, inM_; std::vector<Seg> inbox_; std::condition_variable rd_, wr_;
    bool touched_ = false;                                       // reader thread only
    std::atomic<int64_t> used_;
    int phase_ = SYN_;
    uint32_t rcvNxt_, adv_; Ring rx_{RX_MAX}; std::vector<std::pair<uint32_t, Bytes>> ooo_;      // app -> server; adv: right edge of the window the app's side knows
    bool hasFin_ = false, rxFin_ = false, ackDue_ = false; uint32_t finAt_ = 0; size_t ackBytes_ = 0;
    uint32_t una_, nxt_; Ring tx_{TX_MAX}; size_t wnd_;          // server -> app; tx_ from una_ on
    bool finQ_ = false, finSent_ = false, finAcked_ = false; int dup_ = 0;
    bool rec_ = false; uint32_t recover_ = 0, rex_; std::vector<std::pair<uint32_t, uint32_t>> have_;      // SACK: what is there behind the first hole; sent again up to rex_
    int64_t rto_ = RTO, timerAt_ = 0, heard_;
    size_t mss_ = 536; int wsTx_ = -1; bool sack_ = false;
    bool detached_ = false;                                      // nobody serves it any more: what is queued still goes out, new data of the app is thrown away

    void answerSyn(Engine& e);
    void deliver(Engine& e, int flags, uint32_t seq, uint32_t ack, uint16_t wnd, const uint8_t* o, size_t no, const uint8_t* d, size_t n);
    bool settle(Engine& e);
    bool sameSyn(uint32_t seq);
    int64_t tick(Engine& e, int64_t now);
    void abandon(Engine& e);
    // m_ held
    void finish(Engine& e);
    void segment(Engine& e, int flags, uint32_t seq, uint32_t ack, uint16_t wnd, const uint8_t* o, size_t no, const uint8_t* d, size_t n);
    void acked(Engine& e, uint32_t ack, uint16_t wnd, const uint8_t* o, size_t no, bool bare);
    bool learn(const uint8_t* o, size_t n);
    void holes(Engine& e);
    void received(Engine& e, uint32_t seq, const uint8_t* d, size_t n, bool fin);
    void endReached();
    void fillHoles();
    uint16_t window();
    void emit(Engine& e, int flags, uint32_t seq, size_t off, size_t n, const uint8_t* o = nullptr, size_t no = 0);
    void synAck(Engine& e);
    void ack(Engine& e);
    void push(Engine& e);
    void again(Engine& e);
    void arm(Engine& e);
    void die(Engine& e);
    void reset(Engine& e);
};
using FlowP = std::shared_ptr<Flow>;

class Engine : public std::enable_shared_from_this<Engine> {
public:
    // A datagram of an app; called by the reader thread: must not wait.
    using OnUdp = std::function<void(const Key& k, const uint8_t* d, size_t n)>;
    Engine(std::shared_ptr<Nic> nic, int mtu, OnUdp onUdp);
    // Addresses of the VPN server. Its own traffic goes around the adapter; when Windows has just dropped that route (Wi-Fi went away) it would
    // come in here and be carried through itself, more and more of it. TCP to them is refused, UDP is dropped.
    void outside(std::set<uint32_t> ips) { std::lock_guard<std::shared_mutex> l(outM_); outside_ = std::move(ips); }
    ~Engine();
    void start();
    void stop();                                                 // resets every connection; the adapter is not used any more when it returns
    bool running() const { return !stopped_; }
    FlowP accept();                                              // the next connection of an app, null = stopped
    // A datagram for the app k.src:k.sport, from k.dst:k.dport. Any thread
    void udpWrite(const Key& k, const uint8_t* d, size_t n);
    size_t active() { std::lock_guard<std::mutex> l(flowsM_); return flows_.size(); }
    uint64_t packetsIn() const { return in_; }                   // from the apps
    uint64_t packetsOut() const { return outN_; }
private:
    friend class Flow;
    static constexpr size_t MAX_FLOWS = 1024;
    static constexpr int BATCH = 64;                             // packets read in a row before the ACKs go out
    struct Frag { std::map<size_t, Bytes> parts; long total = -1; int64_t at = 0; };
    using FragKey = std::pair<uint64_t, uint32_t>;
    std::shared_mutex outM_; std::set<uint32_t> outside_;
    bool isOutside(uint32_t ip) { std::shared_lock<std::shared_mutex> l(outM_); return outside_.count(ip) != 0; }
    std::shared_ptr<Nic> nic_; const int mtu_; OnUdp onUdp_;
    std::shared_mutex nicM_; bool open_ = true;
    std::atomic<bool> stopped_{false}; std::thread th_; std::once_flag stopOnce_;
    std::mutex flowsM_; std::unordered_map<Key, FlowP, KeyHash> flows_;
    std::mutex accM_; std::condition_variable accCv_; std::deque<FlowP> acc_;
    std::atomic<int64_t> due_{INT64_MAX};                        // when the reader must look at the timers
    std::atomic<uint16_t> ipId_{1}; std::atomic<uint64_t> in_{0}, outN_{0};
    std::vector<FlowP> touched_; std::map<FragKey, Frag> frags_; std::thread::id readerId_;
    std::mutex goneM_; std::vector<FlowP> gone_;                 // ended connections, let go of when nobody holds their lock

    void run();
    void input(const uint8_t* p, size_t n);
    void packet(const uint8_t* ip, const uint8_t* d, size_t n, uint32_t src, uint32_t dst);
    bool reassemble(const uint8_t* p, size_t n, size_t ihl, uint32_t src, uint32_t dst, int fr, Bytes& out);
    void tcp(const uint8_t* d, size_t n, uint32_t src, uint32_t dst);
    void udp(const uint8_t* ip, const uint8_t* d, size_t n, uint32_t src, uint32_t dst);
    void noV6(const uint8_t* p, size_t n);
    void refuse(const Key& k, uint32_t seq, uint32_t ack, int flags, size_t len);
    void makeRoom();
    std::vector<FlowP> all() { std::lock_guard<std::mutex> l(flowsM_); std::vector<FlowP> v; for (auto& f : flows_) v.push_back(f.second); return v; }
    void sendIp(int proto, uint32_t from, uint32_t to, const uint8_t* d, size_t n);
    void write(const uint8_t* a, size_t na, const uint8_t* b = nullptr, size_t nb = 0, const uint8_t* c = nullptr, size_t nc = 0);
    void accepted(Flow* f);
    void gone(Flow* f);
    void timer(int64_t at);
};

// A connection as the local proxy knows them. Closed after shutdownWrite(): a clean end; without: a reset.
class FlowSock : public ISock {
public:
    FlowSock(std::shared_ptr<Engine> e, FlowP f) : e_(std::move(e)), f_(std::move(f)) {}
    ~FlowSock() override { close(); }
    long read(uint8_t* b, size_t n) override { return f_->read(*e_, b, n); }
    bool writeAll(const uint8_t* b, size_t n) override { return f_->write(*e_, b, n); }
    void shutdownWrite() override { clean_ = true; f_->fin(*e_); }
    void close() override { if (!closed_.exchange(true)) f_->close(*e_, !clean_); }
    void setReadTimeout(int) override {}
private:
    std::shared_ptr<Engine> e_; FlowP f_; std::atomic<bool> clean_{false}, closed_{false};
};

}  // namespace tun
}  // namespace ajk
