// AJK client: WebSocket transport (+TLS, +HTTP proxy/payload), framed AEAD channel, tunnels, probe.
#pragma once
#include "crypto.h"
#include "net.h"
#include "profile.h"
#include "stream.h"
#include <atomic>
#include <functional>
#include <memory>
#include <mutex>

namespace ajk {

// Device identity sent with every command (server counts the device limit by id).
void setDevice(const std::string& id, const std::string& name);

class Tunnel {
public:
    Tunnel(SockPtr ws, const std::string& secret);   // ws = socket after the WebSocket handshake
    Tunnel(StreamPtr st, const std::string& secret); // XHTTP / AJKDNS / AJKDNS2: plain byte stream, no WebSocket framing
    virtual ~Tunnel();
    virtual void send(const uint8_t* d, size_t n);           // throws IoError
    virtual void sendEof();
    // returns false at EOF; first call (or awaitConnected) validates the server status byte
    virtual bool recv(Bytes& out);
    virtual void awaitConnected();
    virtual void close();
    virtual void lowLatency();                               // a game / a call runs on it
    bool alive();                                            // false: broken while it waited unused
    void sendCommand(int cmd, const std::string& host, int port, int cc);
protected:
    Tunnel() = default;   // SOCKS5 / VLESS
private:
    SockPtr s_;
    StreamPtr st_;
    void init(const std::string& secret);
    std::unique_ptr<ChaCha20Poly1305> tx_, rx_;
    uint64_t txn_ = 0, rxn_ = 0;
    Bytes prefix_;
    std::mutex txMu_;
    bool statusChecked_ = false;
    // websocket framing state
    Bytes cur_; size_t curOff_ = 0;
    std::mutex wsMu_;
    bool readExact(uint8_t* b, size_t n);
    void wsWrite(const uint8_t* d, size_t n);
    bool wsFill();
};
using TunnelPtr = std::shared_ptr<Tunnel>;

class MuxPool;
namespace udp { class Link; }

class Client {
public:
    explicit Client(const Profile& p);
    const Profile& profile() const { return p_; }
    void setCongestion(int id) { cc_ = (id >= 1 && id <= 4) ? id : 0; }   // 0 default, 1 BBR, 2 CUBIC, 3 BBR v2, 4 BBR v3
    TunnelPtr openUdp(const std::string& host, int port) { return open(host, port, 2); }   // one frame = one datagram
    TunnelPtr openTcp(const std::string& host, int port) { return open(host, port, 1); }                 // throws IoError
    // connect + authenticate + ask the server to reach host:port; returns ms, throws IoError with a readable reason
    long probe(const std::string& host, int port, int timeoutMs);
    // Latency like a speed test shows it: one round trip on an OPEN connection (best of a few), after an end-to-end check.
    // Before, the whole setup (TCP + TLS + WebSocket + AJK login + the server's connect = 4-6 round trips) was timed.
    long latency(int timeoutMs);
    // Ready connections: TCP + TLS + WebSocket / HTTPUpgrade / XHTTP / gRPC are done before an app asks, so a new connection
    // costs no round trip of its own. Not for DNS tunnels, VDNS and SOCKS5 servers. Off for tests of a server.
    void enablePool(bool on);
    // Games / calls running now: fewer ready connections, no handshake bursts beside them.
    void dropReady();                                               // they are probably dead (broke together with one that did)
    void gameFlow(int plusMinus) { games_ += plusMinus; }
    // AJK-MUX (XTCP / XUDP): not used by the app any more, only by the latency test and tests/mux_test.cpp.
    void setMux(bool on, int sessions);
    bool muxActive();
    // Network changed: mux tunnels and the VDNS tunnel belong to the old path, drop them now (connections on them fail at once).
    void resetConnections();
    // UDP server type: open connections of the apps survive a network change, they are not cut.
    bool survives() const { return link_ != nullptr; }
    std::string debugState() const;                                 // UDP: one line for logs and tests
    void onQuiet(std::function<void()> f);                          // UDP: nothing came back for 3 s. Called from its thread, must not block
    bool failing() const { return fails_ >= 3; }                    // several connections in a row did not come up
    ~Client();
private:
    Profile p_;
    std::shared_ptr<udp::Link> link_;                               // UDP servers: one session carries everything (udplink.h)
    std::atomic<int> cc_{1}, fails_{0};
    std::mutex muxMu_;
    std::shared_ptr<MuxPool> mux_;
    struct Pool;
    std::shared_ptr<Pool> pool_;                                    // guarded by muxMu_
    std::atomic<int> games_{0};
    std::shared_ptr<Pool> pool();
    SockPtr v2Transport();                                          // V2RAY up to the point where the VLESS / VMess request goes out
    TunnelPtr v2Open(SockPtr s, const std::string& host, int port, int cmd);
    bool muxable() const;
    TunnelPtr channel();                 // AJK channel over this profile's transport, no command sent yet
    std::shared_ptr<MuxPool> muxPool();
    SockPtr dial(const std::string& wsKey, std::string& headFromPayload, std::string& keyUsed);
    SockPtr openWs();
    TunnelPtr open(const std::string& host, int port, int cmd);
    TunnelPtr openIt(const std::string& host, int port, int cmd);
};

// Payload template renderer (Injector.java)
std::string renderPayload(const Profile& p, const std::string& tmpl, const std::string& wsKey);

}  // namespace ajk
