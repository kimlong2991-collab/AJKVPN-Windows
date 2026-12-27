#include "tunplane.h"
#include <chrono>
#include <cstring>

namespace ajk {

TunPlane::TunPlane(std::shared_ptr<LocalProxy> proxy, std::shared_ptr<tun::Nic> nic, int mtu, uint32_t gateway) : proxy_(std::move(proxy)), gw_(gateway) {
    udp_ = std::make_shared<UdpFlows>(*proxy_);
    engine_ = std::make_shared<tun::Engine>(std::move(nic), mtu, [this](const tun::Key& k, const uint8_t* d, size_t n) { onUdp(k, d, n); });
    engine_->start();
    accept_ = std::thread([this] {
        while (tun::FlowP f = engine_->accept()) {
            auto c = std::make_shared<tun::FlowSock>(engine_, f);
            // Windows asks its DNS server over TCP when an answer was too long
            const std::string host = f->key.dst == gw_ && f->key.dport == 53 ? "1.1.1.1" : tun::ipText(f->key.dst);
            const int port = f->key.dport;
            auto p = proxy_;
            try { std::thread([p, c, host, port] { try { p->serveApp(c, host, port); } catch (...) { c->close(); } }).detach(); }
            catch (...) { c->close(); }                          // no thread left: this app is told at once, the others go on
        }
    });
    sweep_ = std::thread([this] {
        std::unique_lock<std::mutex> l(m_);
        while (!cv_.wait_for(l, std::chrono::seconds(5), [this] { return over_; })) udp_->sweep();
    });
}

void TunPlane::outside(const std::vector<std::string>& ips) {
    std::set<uint32_t> s;
    for (auto& ip : ips) { NetAddr a; if (a.parse(ip) && !a.v6) s.insert((uint32_t)a.ip[0] << 24 | (uint32_t)a.ip[1] << 16 | (uint32_t)a.ip[2] << 8 | a.ip[3]); }
    engine_->outside(std::move(s));
}

void TunPlane::stop() {
    { std::lock_guard<std::mutex> l(m_); if (over_) return; over_ = true; }
    cv_.notify_all();
    engine_->stop();
    accept_.join(); sweep_.join();
    udp_.reset();                                                // after the engine: its thread was the only one that adds to them
}

// The reader thread: nothing here waits.
void TunPlane::onUdp(const tun::Key& k, const uint8_t* d, size_t n) {
    if (k.dst == gw_ && k.dport != 53) return;                   // NetBIOS and the like, meant for the adapter itself
    Bytes id(12); memcpy(id.data(), &k.src, 4); memcpy(&id[4], &k.dst, 4); memcpy(&id[8], &k.sport, 2); memcpy(&id[10], &k.dport, 2);
    std::shared_ptr<tun::Engine> e = engine_;
    udp_->packet(id, tun::ipText(k.dst), k.dport, Bytes(d, d + n), [e, k](const uint8_t* r, size_t m) { e->udpWrite(k, r, m); });
}

}  // namespace ajk
