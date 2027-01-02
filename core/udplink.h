// The "UDP" server type (Android: AjkUdp.java, iOS: udplink.go): sockets, server ports, login and threads around one Session.
//
// All connections of the PC share one session, so a new connection costs no round trip of its own: its first data leaves at once. The
// server listens on a range of ports and every packet goes to another one; ports that get nothing through are found and left out. The
// session is known by a number inside the packets, not by the PC's address: after Wi-Fi <-> cable it simply goes on.
#pragma once
#include "ajk.h"
#include "udpways.h"

namespace ajk {
namespace udp {

class Link : public std::enable_shared_from_this<Link> {
public:
    explicit Link(const Profile& p);
    TunnelPtr openTcp(const std::string& host, int port);        // throw IoError
    TunnelPtr openUdp(const std::string& host, int port);
    // The PC is on another network, or nothing came through for a while. The session moves to new sockets and goes on; when that has already
    // been tried without an answer, it is given up and the next connection logs in anew.
    void moved();
    void close();
    long rttMs();                                                // lowest round trip as measured by the packets themselves; -1 = no session
    void onQuiet(std::function<void()> f) { std::lock_guard<std::mutex> l(m_); onQuiet_ = std::move(f); }      // the session ended because nothing came back. Must not block
    std::string state();                                         // one line for logs and tests
private:
    friend class TcpTunnel; friend class UdpTunnel;
    using Guard = std::unique_lock<std::mutex>;
    struct Live {                                                // one session
        Live(const Config& c, int64_t now, const Bytes& id, const Bytes& pad, const Bytes& tx, const Bytes& rx, const NetAddr& a) : s(c, now, id, pad, tx), cid(id), rxKey(rx), ip(a) {}
        Session s; const Bytes cid, rxKey; const NetAddr ip;
    };
    using LiveP = std::shared_ptr<Live>;
    struct Port { std::shared_ptr<UdpPort> c; std::atomic<int> id{0}; };       // id = its number in a way; 0 = gone
    using PortP = std::shared_ptr<Port>;
    struct Old { PortP s; int64_t at; };
    struct Answer { std::string err; Bytes a; NetAddr from; int way; };
    struct Trial { int way, n; LookPathP x; };
    struct Out { std::shared_ptr<UdpPort> c; NetAddr to; int port; Bytes d; };
    struct Queue { std::mutex m; std::condition_variable cv; std::deque<Out> q; bool over = false; };      // packets on their way to the sender

    const Profile p_; const std::string host_; Bytes obfs_; uint32_t pad_[8];
    Looks looks_;
    std::mutex m_; std::condition_variable change_, wakeCv_; bool wake_ = false;
    std::function<void()> onQuiet_;
    LiveP live_; std::unique_ptr<Ways> ways_;
    bool connecting_ = false, closed_ = false, ticking_ = false;
    std::string failure_; int64_t failedAt_ = -NEVER / 2;
    std::vector<PortP> socks_; std::unordered_map<int, PortP> bySlot_; std::deque<Old> old_;
    int renewN_ = 0, epoch_ = 0, resets_ = 0; int64_t renewedAt_ = 0, armed_ = 0, movedAt_ = -NEVER / 2, nudgeAt_ = 0, resetAt_ = -NEVER / 2, anewAt_ = 0; std::string home_;      // anewAt_: in a silence, when everything is tried anew next
    Bytes waitCid_, waitNonce_; std::unique_ptr<Answer> answer_;              // the login that is waiting for its answer
    bool canLook_ = false, trialAll_ = false, trialBig_ = false; std::vector<Trial> trial_; int64_t trialNext_ = 0;      // the server knows the looks; those being tried
    std::shared_ptr<Queue> outq_;

    LiveP session(Guard& l);
    LiveP login(Guard& l);
    void loginAnswer(int64_t pn, const uint8_t* b, size_t n, const NetAddr& from, int way);
    void special(const uint8_t* b, size_t n, int64_t pn, const NetAddr& from, int way);
    PortP openPort(bool v6);
    void openSockets(bool v6);
    void renewSocket(bool v6);
    void retire(const PortP& s);
    void dropOld();
    void name(const PortP& s, int k) { const int id = ways_->renew(k); s->id = id; bySlot_[id] = s; }
    void closeSockets();
    void receive(PortP s);
    void pump(int64_t now);
    void send(Live& v, Bytes d, int way, int64_t now);
    void out(Live& v, Bytes d, int way, const LookPathP& x);
    void put(Out&& o);
    static void sender(std::shared_ptr<Queue> q);
    void tick();
    void wake() { wake_ = true; wakeCv_.notify_all(); }
    void hangUp();
    void anew(Live& v, int64_t now);
    void tryLooks(Live& v, int64_t now);
    void addTrial(int k);
    void dropTrial() { for (auto& t : trial_) looks_.drop(t.way); trial_.clear(); }
};

}  // namespace udp
}  // namespace ajk
