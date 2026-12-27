// Local SOCKS5 + HTTP(S) proxy on 127.0.0.1 that relays every connection through an AJK tunnel.
#pragma once
#include "ajk.h"
#include "dnsproxy.h"
#include <atomic>
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <thread>
#include <vector>

namespace ajk {

// Always owned by a shared_ptr (make_shared): every connection thread holds a reference, so the proxy outlives the
// threads that use it. Before, switching servers destroyed it while browser connections were still running -> crash.
class UdpFlows;

class LocalProxy : public std::enable_shared_from_this<LocalProxy> {
public:
    ~LocalProxy() { stop(); }
    bool start(std::shared_ptr<Client> client, int port, std::string& err);   // port 0 = pick a free one
    // Stops accepting and closes every open connection and tunnel (their threads end on their own). Port free on return.
    void stop();
    int port() const { return lis_.port(); }
    bool running() const { return running_; }
    uint64_t bytesUp() const { return up_ + (dns_ ? dns_->bytesUp() : 0); }
    uint64_t bytesDown() const { return down_ + (dns_ ? dns_->bytesDown() : 0); }
    int activeFlows() const { return active_; }
    static std::atomic<int> lingerMs;                        // how long a connection whose app hung up waits for the server (30 s)
    std::function<void(const std::string&)> onError;     // called from worker threads
    uint64_t requests() const { return requests_; }          // connections and UDP flows asked for by apps
    // DNS lookups of the whole PC (TUN mode's DNS server and apps that ask a resolver themselves): one open tunnel, one cache
    std::shared_ptr<DnsProxy> dns() const { return dns_; }
    // Smart connect: the running proxy goes on with another server; app connections are closed, the apps reconnect at once.
    void setClient(std::shared_ptr<Client> c);
    std::shared_ptr<Client> client() const { std::lock_guard<std::mutex> g(clientMu_); return client_; }
    // UDP through the tunnel (games, voice calls). Off: only DNS (port 53). QUIC (UDP 443) is always refused: carried inside
    // TCP it is slower than plain TCP, and browsers use TCP at once.
    void setUdp(bool on) { udpOn_ = on; }
    // Network changed: every running connection rides on a tunnel socket of the OLD path that is dead but would only fail after
    // minutes. Close them now so the apps reconnect at once over the new network.
    // UDP server type: they go on over the new network, nothing is closed.
    void resetFlows();
    // TUN mode (AJKTUN): one connection of an app, until it is over.
    void serveApp(SockPtr c, const std::string& host, int port);
    using UdpSink = std::function<void(const uint8_t* d, size_t n)>;                    // back to the app
private:
    friend class UdpFlows;
    void reopen(bool otherServer);
    Listener lis_;
    std::shared_ptr<Client> client_; mutable std::mutex clientMu_;
    std::shared_ptr<DnsProxy> dns_;
    std::atomic<uint64_t> requests_{0};
    std::atomic<unsigned> epoch_{0};                         // counts network / server changes
    std::atomic<bool> running_{false};
    std::atomic<uint64_t> up_{0}, down_{0};
    std::atomic<int> active_{0};
    std::atomic<bool> udpOn_{true};
    std::mutex liveMu_;
    std::set<TunnelPtr> live_;
    std::set<SockPtr> socks_;                      // app connections being served (closed by stop())
    std::thread acceptor_;
    void serve(SockPtr c);
    void handle(SockPtr c);
    void relay(SockPtr c, TunnelPtr t);
    void udpAssociate(SockPtr c);
    // A tunnel for an app. When the network or the server changes while it is still being opened, it is opened again the new way
    // at once: the app that waits for it notices nothing.
    TunnelPtr openNow(bool udp, const std::string& host, int port, const std::function<bool()>& stop = nullptr);
    void flowLoop(const UdpSink& back, void* flow, const std::string& host, int dport);
};

// The UDP flows of the apps, one per app port and destination. Nothing in here waits for the network.
class UdpFlows {
public:
    explicit UdpFlows(LocalProxy& p) : p_(p) {}
    ~UdpFlows();
    void packet(const Bytes& key, const std::string& host, int dport, Bytes&& d, const LocalProxy::UdpSink& back);
    void sweep();                                                // every few seconds: ends flows that are idle for 3 min
private:
    LocalProxy& p_;
    std::mutex m_; std::map<Bytes, std::shared_ptr<void>> flows_;
    std::vector<std::shared_ptr<void>> ended_;                   // closed flows whose threads are still finishing: never waited for
};

}  // namespace ajk
