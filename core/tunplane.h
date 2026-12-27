// The PC's traffic on our own TUN engine (core/ajaktun.h): every TCP connection and UDP flow of the apps is carried by the client of the local
// proxy, so every server type works, and Smart connect, the network guard and the counters are the same as without TUN mode.
#pragma once
#include "ajaktun.h"
#include "localproxy.h"

namespace ajk {

class TunPlane {
public:
    // gateway: the address on the adapter that is the PC's DNS server (nothing listens there: lookups are taken out of the packets)
    TunPlane(std::shared_ptr<LocalProxy> proxy, std::shared_ptr<tun::Nic> nic, int mtu, uint32_t gateway);
    ~TunPlane() { stop(); }
    void stop();                                                 // the adapter is not used any more when it returns
    void outside(const std::vector<std::string>& ips);           // IPv4 addresses of the VPN server: never carried (see Engine::outside)
    bool running() const { return engine_->running(); }          // false: the adapter is gone
    uint64_t packetsIn() const { return engine_->packetsIn(); }
    uint64_t packetsOut() const { return engine_->packetsOut(); }
private:
    std::shared_ptr<LocalProxy> proxy_; const uint32_t gw_;
    std::shared_ptr<UdpFlows> udp_; std::shared_ptr<tun::Engine> engine_;
    std::thread accept_, sweep_;
    std::mutex m_; std::condition_variable cv_; bool over_ = false;
    void onUdp(const tun::Key& k, const uint8_t* d, size_t n);
};

}  // namespace ajk
