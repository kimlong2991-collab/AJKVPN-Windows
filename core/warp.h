// Settings > Cloudflare WARP (TUN mode, like the Android app): PC -> the user's server -> Cloudflare WARP -> internet, so
// websites see a Cloudflare address. The TUN adapter's raw IPv4 packets go into a WireGuard session with WARP; its UDP
// datagrams travel through the AJK server (Client::openUdp), so no TCP/IP stack is needed. The free WARP device is signed
// up on first use (through the server: the local proxy's HTTP CONNECT) and saved in %APPDATA%\AJKVPN (DPAPI-protected).
// Sign-up request and the 3-byte client id as in shahradelahi/cloudflare-warp (MIT); data path from the WireGuard paper.
// Not affiliated with Cloudflare. Qt-free.
#pragma once
#include "ajk.h"
#include <atomic>
#include <condition_variable>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

namespace ajk {

struct WarpDevice {
    Bytes priv, peer, clientId;   // 32, 32, 3 bytes
    std::string v4;               // the device address inside WARP, e.g. 172.16.0.2
    int64_t at = 0;               // sign-up time (unix seconds)
    int endpoint = 0;             // index of the WARP address that answered last time
};

// The saved device, or a new one: through the local proxy on 127.0.0.1:proxyPort first (zero-data plans reach nothing
// else), then direct. Throws IoError with a readable reason.
WarpDevice warpDevice(int proxyPort);
void warpSave(const WarpDevice& d);
void warpForget();

class WarpPlane {
public:
    static constexpr int MTU = 1280;
    using Opener = std::function<TunnelPtr(const std::string&, int)>;   // UDP tunnel to host:port (Client::openUdp)
    using Sink = std::function<void(const uint8_t*, size_t)>;          // IPv4 packet for the adapter
    WarpPlane(const WarpDevice& d, Opener open, Sink sink);
    ~WarpPlane();
    bool connect(int timeoutMs);          // starts the threads, waits for WARP's handshake answer
    bool online(int timeoutMs);           // true once a DNS answer came back through WARP
    void input(const uint8_t* p, size_t n);   // one packet from the adapter
    void reconnect();                     // network changed: new UDP tunnel, same WireGuard session
    void stop();
    int endpoint() const;
    uint32_t address() const { return addr_; }
    uint64_t bytesUp() const { return up_; }
    uint64_t bytesDown() const { return down_; }
private:
    struct Session;
    struct Pending;
    void data(const std::shared_ptr<Session>& s, const uint8_t* p, size_t n);
    void transmit(Bytes m);
    void handshake();
    void receive(Bytes& m);
    void response(const Bytes& m);
    void transport(const Bytes& m);
    void refuse(const uint8_t* p, size_t n, size_t h);
    bool takeProbe(const uint8_t* p, size_t n);
    Bytes stamp();
    void linkLoop();
    void timerLoop();
    void sendLoop();
    void closeWire();

    Bytes priv_, peer_, reserved_, pub_, staticDh_, mac1Key_;
    uint32_t addr_ = 0;
    Opener open_;
    Sink sink_;

    std::mutex mu_;                      // sessions + handshake
    std::shared_ptr<Session> cur_, prev_;
    std::shared_ptr<Pending> pending_;
    int tries_ = 0;
    int64_t lastStamp_ = 0;

    std::mutex wireMu_;
    TunnelPtr wire_;
    std::mutex qMu_;
    std::condition_variable qCv_;
    std::deque<Bytes> queue_;
    std::atomic<int64_t> ep_{0};
    std::atomic<bool> run_{false};
    std::atomic<int64_t> lastTx_{0};
    std::atomic<int64_t> unanswered_{0};
    std::mutex upMu_;
    std::condition_variable upCv_;
    bool upDone_ = false;
    std::thread link_, timer_, sender_;
    std::atomic<uint64_t> up_{0}, down_{0};

    std::mutex probeMu_;
    uint16_t probePort_ = 0;
    bool probeWaiting_ = false, probeGot_ = false;
    uint8_t probeId_[2] = {0, 0};
    std::condition_variable probeCv_;
};

}  // namespace ajk
