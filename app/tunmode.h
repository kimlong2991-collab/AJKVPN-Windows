// Full-device "TUN mode" (MTU 1420): Wintun adapter + hev-socks5-tunnel (tun2socks as fallback) -> local SOCKS5 -> AJK tunnel, plus a DNS forwarder (UDP DNS from
// Windows -> core/dnsproxy.h: one open tunnel + cache; AAAA answered empty so apps stay on IPv4) and bypass routes for the server.
// Windows only; on other platforms start() fails with a clear message. Qt-free so it can run on worker threads.
#pragma once
#include "../core/ajk.h"
#include "../core/dnsproxy.h"
#include <map>
#include <memory>
#include <string>
#include <vector>

class TunSession {
public:
    TunSession();
    ~TunSession();
    // Blocking (call from a worker thread). Needs administrator rights, wintun.dll and hev-socks5-tunnel.exe (or tun2socks.exe) in exeDir.
    // Quick (one click = connected): true as soon as adapter, routes and DNS are up; trafficOk() looks afterwards, behind the running
    // VPN. Else, and always with WARP, traffic through the adapter has been tested end to end on success.
    bool start(std::shared_ptr<ajk::Client> client, int socksPort, const std::string& exeDir, std::string& err);
    void stop();
    void setQuick(bool on) { quick_ = on; }
    void setTun2socks(bool on) { t2s_ = on; }                      // this PC cannot use hev-socks5-tunnel: go to tun2socks directly
    // A real request through the adapter, up to 18 s. False: the packet engine moves nothing (err says more).
    bool trafficOk(std::string& err);
    bool canUseTun2socks() const { return hev_ && hasT2s_; }       // hev runs, and tun2socks.exe is there as well
    // UDP for games: a quiet UDP session is kept for 3 min (default 1 min cut long pauses in a match)
    void setUdpGaming(bool on) { udpGaming_ = on; }
    void setDns(std::shared_ptr<ajk::DnsProxy> dns) { dns_ = std::move(dns); }     // before start(): answers the PC's lookups
    // Smart connect while the VPN is up: the real adapter (0 = offline), to test other servers around the tunnel ...
    unsigned realInterface();
    // ... and to go on with one of them: its addresses are pinned and routed around the tunnel, everything else stays as it is.
    bool switchServer(std::shared_ptr<ajk::Client> client, const std::map<std::string, std::vector<std::string>>& hosts, std::string& err);
    // Cloudflare WARP: the adapter's packets go into WireGuard (core/warp.h) in this process instead of hev-socks5-tunnel
    void setWarp(bool on) { warp_ = on; }
    uint64_t warpUp() const;     // bytes through WARP (0 without it)
    uint64_t warpDown() const;
    // The PC moved to another network: re-create the server's bypass routes through the CURRENT real gateway / adapter.
    // Before, they stayed on the old one, so the tunnel's own traffic had no way out until the user reconnected.
    void refreshRoutes();
    // Checked every few seconds while connected (cheap, no waiting):
    bool engineRunning(std::string& log);   // false: the packet engine stopped by itself, log = the end of its log
    bool routesPresent();                   // false: Windows dropped a server bypass route (Wi-Fi / adapter reset) -> refreshRoutes()
    static bool isAdmin();
    static bool relaunchAsAdmin(const std::string& args = "--elevated --connect");   // UAC prompt; true if the elevated copy was started
    static bool filesPresent(const std::string& exeDir, std::string& missing);
    // After a crash: remove the bypass routes and the engine (hev-socks5-tunnel.exe / tun2socks.exe) a previous run left behind (needs administrator).
    static void cleanupStale();
private:
    bool startWith(bool hev, std::shared_ptr<ajk::Client> client, int socksPort, const std::string& exeDir, std::string& err);
    bool startWarp(std::shared_ptr<ajk::Client> client, int socksPort, const std::string& exeDir, std::string& err);
    bool routeServer(std::string& err);     // step 1 of both: the server's addresses pinned and routed around the tunnel
    struct Impl;
    std::unique_ptr<Impl> d_;
    bool udpGaming_ = true;
    bool warp_ = false, quick_ = false, t2s_ = false, hev_ = false, hasT2s_ = false;
    std::shared_ptr<ajk::DnsProxy> dns_;
};
