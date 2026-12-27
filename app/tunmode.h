// Full-device "TUN mode" (MTU 1420): a Wintun adapter whose packets go straight into AJKTUN (core/ajaktun.h), our own engine inside this program,
// and from there into the VPN tunnel; DNS lookups are taken out of the packets (core/dnsproxy.h: one open tunnel + cache; AAAA answered empty
// so apps stay on IPv4). Bypass routes keep the server itself outside. No second program, no SOCKS5 in between.
// Windows only; on other platforms start() fails with a clear message. Qt-free so it can run on worker threads.
#pragma once
#include "../core/ajk.h"
#include "../core/localproxy.h"
#include <map>
#include <memory>
#include <string>
#include <vector>

class TunSession {
public:
    TunSession();
    ~TunSession();
    // Blocking (call from a worker thread). Needs administrator rights and wintun.dll in exeDir.
    // Quick (one click = connected): true as soon as adapter, routes and DNS are up; trafficOk() looks afterwards, behind the running
    // VPN. Else, and always with WARP, traffic through the adapter has been tested end to end on success.
    // The proxy (running) serves the apps' connections; its client is the server.
    bool start(std::shared_ptr<ajk::Client> client, std::shared_ptr<ajk::LocalProxy> proxy, const std::string& exeDir, std::string& err);
    void stop();
    void setQuick(bool on) { quick_ = on; }
    // A real request through the adapter, up to 18 s. False: the packet engine moves nothing (err says more).
    bool trafficOk(std::string& err);
    // Smart connect while the VPN is up: the real adapter (0 = offline), to test other servers around the tunnel ...
    unsigned realInterface();
    // ... and to go on with one of them: its addresses are pinned and routed around the tunnel, everything else stays as it is.
    bool switchServer(std::shared_ptr<ajk::Client> client, const std::map<std::string, std::vector<std::string>>& hosts, std::string& err);
    // Cloudflare WARP: the adapter's packets go into WireGuard (core/warp.h) instead of AJKTUN
    void setWarp(bool on) { warp_ = on; }
    uint64_t warpUp() const;     // bytes through WARP (0 without it)
    uint64_t warpDown() const;
    // The PC moved to another network: re-create the server's bypass routes through the CURRENT real gateway / adapter.
    // Before, they stayed on the old one, so the tunnel's own traffic had no way out until the user reconnected.
    void refreshRoutes();
    // Checked every few seconds while connected (cheap, no waiting):
    bool engineRunning(std::string& log);   // false: the adapter is gone (another program removed it), log = what is known
    bool routesPresent();                   // false: Windows dropped a server bypass route (Wi-Fi / adapter reset) -> refreshRoutes()
    static bool isAdmin();
    static bool relaunchAsAdmin(const std::string& args = "--elevated --connect");   // UAC prompt; true if the elevated copy was started
    static bool filesPresent(const std::string& exeDir, std::string& missing);
    // After a crash: remove the bypass routes a previous run left behind, and the packet engines of versions before 1.3.13 (needs administrator).
    static void cleanupStale();
private:
    bool startTun(std::shared_ptr<ajk::LocalProxy> proxy, const std::string& exeDir, std::string& err);
    bool openAdapter(const std::string& exeDir, std::string& err);         // Wintun adapter + session, waits until it is up
    bool configure(const char* addr, int prefix, const char* gw, int mtu, std::string& err);      // address, metric, MTU, the two /1 routes
    bool startWarp(std::shared_ptr<ajk::Client> client, int socksPort, const std::string& exeDir, std::string& err);
    bool routeServer(std::string& err);     // step 1 of both: the server's addresses pinned and routed around the tunnel
    struct Impl;
    std::unique_ptr<Impl> d_;
    bool warp_ = false, quick_ = false;
};
