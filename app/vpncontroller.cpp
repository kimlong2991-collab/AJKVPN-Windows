#include "vpncontroller.h"
#include "sysproxy.h"
#include "vaydns.h"
#include "redact.h"
#include <QCoreApplication>
#include <QDateTime>
#include <QNetworkInterface>
#include <QDir>
#include <QFile>
#include <QTextStream>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <netioapi.h>
#endif
#include <QMetaObject>
#include <QPointer>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <mutex>
#include <stdexcept>
#include <thread>

std::atomic<bool> VpnController::only6_{false};

VpnController::VpnController() {
    revealTimer_.setSingleShot(true);
    connect(&revealTimer_, &QTimer::timeout, this, &VpnController::revealNext);
    statsTimer_.setInterval(1000);
    connect(&statsTimer_, &QTimer::timeout, this, [this] {
        quint64 u = bytesUp(), d = bytesDown();
        upSpeed_ = double(u - lastUp_); downSpeed_ = double(d - lastDown_);
        lastUp_ = u; lastDown_ = d;
        emit statsUpdated();
    });
    // While connected: did the PC move to another network or get another address? Windows reports every route change (netKick_
    // looks at once); every 3 s it is checked anyway, together with the packet engine and the stall check.
    netTimer_.setInterval(3000);
    connect(&netTimer_, &QTimer::timeout, this, &VpnController::watchNetwork);
    netKick_.setSingleShot(true);
    connect(&netKick_, &QTimer::timeout, this, &VpnController::watchNetwork);
}

#ifdef _WIN32
static void WINAPI onRouteChange(PVOID ctx, PMIB_IPFORWARD_ROW2, MIB_NOTIFICATION_TYPE) {
    auto* t = static_cast<QTimer*>(ctx);                                     // any thread -> the window's thread
    QMetaObject::invokeMethod(t, [t] { if (!t->isActive()) t->start(300); }, Qt::QueuedConnection);
}
#endif
void VpnController::watchRoutes(bool on) {
#ifdef _WIN32
    HANDLE h = routeNotify_;
    if (on && !h) { if (NotifyRouteChange2(AF_INET, onRouteChange, &netKick_, FALSE, &h) == NO_ERROR) routeNotify_ = h; }
    else if (!on && h) { CancelMibChangeNotify2(h); routeNotify_ = nullptr; }
#else
    (void)on;
#endif
}

void VpnController::watchNetwork() {
    if (state_ != Connected) { lastWatch_ = 0; return; }
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    // The PC slept: the server and the router have forgotten the connections, although the network is the same.
    const bool woke = lastWatch_ && now - lastWatch_ > 25000;
    lastWatch_ = now;
    // Only the adapter that carries the internet traffic counts (its default route outside the VPN adapter). Before,
    // every adapter did: a virtual one (Wi-Fi Direct, Hyper-V / WSL, VirtualBox, Bluetooth, another VPN) coming or going
    // reset every connection - a game's UDP flow too ("no internet" / Roblox error 277 after a few minutes).
    // A new network must last 0.6 s. Offline -> back on the SAME network: the server is asked, and nothing is cut while it answers.
    const QString sig = networkSignature();
    const qint64 off = !sig.isEmpty() && offSince_ ? now - offSince_ : 0;
    if (sig.isEmpty()) { pendSig_.clear(); if (!offSince_) offSince_ = now; }          // offline: keep the last network, wait
    else if (netSig_.isEmpty()) netSig_ = sig;                               // first look after connecting
    else if (sig == netSig_) pendSig_.clear();
    else if (sig != pendSig_) { pendSig_ = sig; pendAt_ = now; netKick_.start(600); }
    else if (now - pendAt_ >= 550) {
        const QString old = netSig_;
        netSig_ = sig; pendSig_.clear(); offSince_ = 0;
        networkChanged("network changed: [" + old + "] -> [" + sig + "]"); return;
    }
    if (!checkTun(!sig.isEmpty())) return;
    if (sig.isEmpty()) return;
    offSince_ = 0;
    if (woke) { networkChanged("the PC woke up"); return; }
    if (off >= 20000) networkChanged("back online after " + QString::number(off / 1000) + " s");
    else if (off && guard_) guard_->poke();
}

// A network that has only IPv6: adapter and gateway (its own addresses change by themselves from time to time and mean nothing).
QString VpnController::networkSignature6() {
#ifdef _WIN32
    PMIB_IPFORWARD_TABLE2 t = nullptr;
    if (GetIpForwardTable2(AF_INET6, &t) != NO_ERROR || !t) return QString();
    ULONG best = ~0UL; QString sig;
    for (ULONG i = 0; i < t->NumEntries; i++) {
        const MIB_IPFORWARD_ROW2& r = t->Table[i];
        if (r.DestinationPrefix.PrefixLength != 0) continue;
        MIB_IPINTERFACE_ROW ir; InitializeIpInterfaceEntry(&ir); ir.Family = AF_INET6; ir.InterfaceLuid = r.InterfaceLuid;
        if (GetIpInterfaceEntry(&ir) != NO_ERROR || !ir.Connected || r.Metric + ir.Metric >= best) continue;
        best = r.Metric + ir.Metric;
        char g[INET6_ADDRSTRLEN] = {0};
        IN6_ADDR gw = r.NextHop.Ipv6.sin6_addr;
        inet_ntop(AF_INET6, &gw, g, sizeof g);
        sig = QString::number((qulonglong)r.InterfaceLuid.Value) + " gw6 " + QString(g);
    }
    FreeMibTable(t);
    return sig;
#else
    return QString();
#endif
}

// The adapter that carries the internet traffic: the best default route that is not on our TUN adapter, with its
// gateway and IPv4 addresses. Empty while offline. Other adapters (virtual, Bluetooth, other VPNs) do not count.
QString VpnController::networkSignature() {
#ifdef _WIN32
    PMIB_IPFORWARD_TABLE2 t = nullptr;
    if (GetIpForwardTable2(AF_INET, &t) != NO_ERROR || !t) return QString();
    NET_LUID tun{};
    bool haveTun = ConvertInterfaceAliasToLuid(L"AJKVPN", &tun) == NO_ERROR;
    ULONG best = ~0UL; NET_LUID luid{}; IN_ADDR gw{}; bool found = false;
    for (ULONG i = 0; i < t->NumEntries; i++) {
        const MIB_IPFORWARD_ROW2& r = t->Table[i];
        if (r.DestinationPrefix.PrefixLength != 0) continue;                   // default routes only
        if (haveTun && r.InterfaceLuid.Value == tun.Value) continue;
        MIB_IPINTERFACE_ROW ir; InitializeIpInterfaceEntry(&ir); ir.Family = AF_INET; ir.InterfaceLuid = r.InterfaceLuid;
        if (GetIpInterfaceEntry(&ir) != NO_ERROR || !ir.Connected) continue;
        ULONG m = r.Metric + ir.Metric;
        if (!found || m < best) { best = m; luid = r.InterfaceLuid; gw = r.NextHop.Ipv4.sin_addr; found = true; }
    }
    FreeMibTable(t);
    if (!found) return only6_ ? networkSignature6() : QString();
    char g[INET_ADDRSTRLEN] = {0};
    inet_ntop(AF_INET, &gw, g, sizeof g);
    QStringList a;
    PMIB_UNICASTIPADDRESS_TABLE at = nullptr;
    if (GetUnicastIpAddressTable(AF_INET, &at) == NO_ERROR && at) {
        for (ULONG j = 0; j < at->NumEntries; j++) {
            if (at->Table[j].InterfaceLuid.Value != luid.Value) continue;
            char s[INET_ADDRSTRLEN] = {0};
            inet_ntop(AF_INET, &at->Table[j].Address.Ipv4.sin_addr, s, sizeof s);
            if (QString(s).startsWith("169.254.")) continue;
            a << QString(s);
        }
        FreeMibTable(at);
    }
    if (a.isEmpty()) return only6_ ? networkSignature6() : QString();
    a.sort();
    return QString::number((qulonglong)luid.Value) + " gw " + QString(g) + " " + a.join(",");
#else
    if (qEnvironmentVariableIsSet("AJKVPN_TEST_NET")) return qEnvironmentVariable("AJKVPN_TEST_NET");      // only set by tests
    QStringList parts;
    for (const QNetworkInterface& i : QNetworkInterface::allInterfaces()) {
        auto f = i.flags();
        if (!(f & QNetworkInterface::IsUp) || !(f & QNetworkInterface::IsRunning) || (f & QNetworkInterface::IsLoopBack)) continue;
        if (i.humanReadableName() == "AJKVPN" || i.name() == "AJKVPN") continue;
        QStringList a;
        for (const QNetworkAddressEntry& e : i.addressEntries()) {
            QHostAddress h = e.ip();
            if (h.protocol() != QAbstractSocket::IPv4Protocol || h.isLoopback()) continue;
            QString s = h.toString();
            if (s.startsWith("10.77.0.") || s.startsWith("169.254.")) continue;
            a << s;
        }
        if (a.isEmpty()) continue;
        a.sort();
        parts << i.name() + "=" + a.join(",");
    }
    parts.sort();
    return parts.join(";");
#endif
}

// Every reset of the tunnel connections, with its reason: %TEMP%\ajkvpn-net.log (kept small).
void VpnController::logNet(const QString& line) {
    QFile f(QDir::tempPath() + "/ajkvpn-net.log");
    if (f.size() > 256 * 1024) f.remove();
    if (!f.open(QIODevice::Append | QIODevice::Text)) return;
    QTextStream(&f) << QDateTime::currentDateTime().toString("yyyy-MM-dd HH:mm:ss") << "  " << line << "\n";
}

// TUN mode: the packet engine must run and the server's bypass route must exist. Before, nobody looked: the app went on
// showing "Connected" while the PC had no internet until the user reconnected.
bool VpnController::checkTun(bool online) {
    if (!tun_) return true;
    std::string log;
    if (!tun_->engineRunning(log)) {
        const QString id = activeId_;
        const qint64 now = QDateTime::currentMSecsSinceEpoch();
        logNet("packet engine stopped, " + QString::fromStdString(log).simplified());
        while (!engineRestarts_.isEmpty() && now - engineRestarts_.first() > 10 * 60 * 1000) engineRestarts_.removeFirst();
        if (engineRestarts_.size() >= 5) {                                   // it keeps dying: say so instead of a loop
            engineRestarts_.clear();
            disconnectNow();
            setState(Error, "The TUN packet engine keeps stopping. See %TEMP%\\ajkvpn-net.log");
            return false;
        }
        engineRestarts_ << now;
        emit message("The packet engine stopped - reconnecting");
        connectTo(id);
        return false;
    }
    if (online && !tun_->routesPresent()) {
        logNet("the server's bypass route was missing: made again");
        auto t = tun_;
        std::thread([t] { t->refreshRoutes(); }).detach();                   // open connections go on over the restored route
    }
    return true;
}

void VpnController::networkChanged(const QString& why) {
    logNet(why);
    if (!guard_) return;
    guard_->change();                                                        // returns at once; the guard goes on until the internet is back
    emit message("Network changed - reconnecting the tunnel");
}

void VpnController::stopWatch() {
    netTimer_.stop(); netKick_.stop(); watchRoutes(false); netSig_.clear(); pendSig_.clear(); offSince_ = 0;
    if (guard_) { guard_->stop(); guard_.reset(); }
}

void VpnController::startGuard(const QString&) {
    auto g = std::make_shared<ajk::NetGuard>();
    auto p = proxy_; auto t = tun_; auto busy = verifying_;
    const bool warp = t && Store::instance().settings.warp;
    std::weak_ptr<ajk::NetGuard> weak = g;
    // a connection that waits in its handshake sends no data at all, so every request counts too
    g->up = [p, t] { return (int64_t)p->bytesUp() + (int64_t)p->requests() * 64 + (t ? (int64_t)t->warpUp() : 0); };
    g->down = [p, t, warp] { return warp ? (int64_t)t->warpDown() : (int64_t)p->bytesDown(); };
    g->failing = [p] { auto c = p->client(); return (c && c->failing()) || (p->dns() && p->dns()->failing()); };
    g->online = [] { return !networkSignature().isEmpty(); };
    g->busy = [busy] { return busy->load(); };
    g->check = [p, t, warp, weak](int ms) {
        auto c = p->client(); if (!c) return false;
        const std::string why = ajk::serverTrouble(c->profile(), ms);
        auto g = weak.lock();
        if (!why.empty()) logNet("no answer: " + redactEndpoints(QString::fromStdString(why)));
        else if (warp && g && !g->recovering()) t->refreshRoutes();         // the server answers and WARP is silent: its tunnel is the dead part
        return why.empty();
    };
    g->reset = [p, t] {
        logNet("old connections cut, new ones opened");
        if (t) t->refreshRoutes();                                           // TUN: the server's bypass route follows the NEW gateway / adapter
        if (auto c = p->client()) c->resetConnections();                     // ready connections + VDNS tunnel of the old path dropped now
        p->resetFlows();                                                     // running connections reset so the apps reconnect at once
    };
    QPointer<VpnController> self(this);
    std::atomic<bool>* replacing = &replacingNow_;                           // the controller is a process-wide singleton
    const bool smart = Store::instance().settings.smart;
    g->dead = [self, smart, replacing, weak] {
        if (!smart || !self || replacing->exchange(true)) return;
        QMetaObject::invokeMethod(self.data(), [self] { if (self) self->replaceDead(); }, Qt::QueuedConnection);
        // the other servers are tested now: a reset in the middle would spoil the test
        for (int i = 0; i < 300 && *replacing; i++) { auto g = weak.lock(); if (!g || !g->alive() || g->changed()) return; g.reset(); std::this_thread::sleep_for(std::chrono::milliseconds(100)); }
    };
    guard_ = g;
    g->start();
    watchQuiet(client_);
}

// UDP servers: nothing came back for 3 s. The guard looks at once instead of after its own 6 s. Never blocks (called from the tunnel).
void VpnController::watchQuiet(const std::shared_ptr<ajk::Client>& c) {
    std::weak_ptr<ajk::NetGuard> g = guard_;
    if (c) c->onQuiet([g] { auto x = g.lock(); if (x && !x->recovering()) x->change(); });      // during a recovery that is no news
}

// Does the server really carry traffic? The VPN is already up; a server that does not answer three tries ends it, with the reason.
void VpnController::verify(int attempt, const QString& id) {
    auto p = proxy_; auto t = tun_; auto g = guard_; auto busy = verifying_;
    if (!p || !g) return;
    *busy = true;
    QPointer<VpnController> self(this);
    std::atomic<int>* current = &attempt_;
    std::thread([self, current, attempt, id, p, t, g, busy] {
        struct Done { std::shared_ptr<std::atomic<bool>> b; ~Done() { *b = false; } } done{busy};
        auto stopped = [&] { return current->load() != attempt; };
        // a missing network is not the server's fault: the guard waits for it
        auto fine = [&] { return stopped() || p->bytesDown() > 0 || g->recovering() || g->changed() || networkSignature().isEmpty(); };
        const uint64_t before = p->requests();
        std::string why;
        for (int i = 0; i < 3; i++) {
            if (i) {
                std::this_thread::sleep_for(std::chrono::milliseconds(400));
                if (stopped()) return;
                if (auto c = p->client()) c->resetConnections();             // what was opened first may hang
            }
            auto c = p->client(); if (!c) return;
            why = ajk::serverTrouble(c->profile(), ajk::NetGuard::CHECK_MS);
            if (why.empty() || fine()) { why.clear(); break; }
        }
        bool serverFault = !why.empty();
        // the packet engine: requests reach the local proxy, or a request of our own comes back through the adapter
        if (!serverFault && t && !stopped() && p->requests() == before) { std::string e; if (!t->trafficOk(e) && p->requests() == before && !g->recovering()) why = e; }
        if (why.empty() || stopped() || !self) return;
        const QString err = QString::fromStdString(why);
        QMetaObject::invokeMethod(self.data(), [self, attempt, id, err, serverFault] { if (self) self->verifyFailed(attempt, id, err, serverFault); }, Qt::QueuedConnection);
    }).detach();
}

void VpnController::verifyFailed(int attempt, const QString& id, const QString& err, bool serverFault) {
    if (attempt != attempt_ || state_ != Connected) return;
    logNet("checked after connecting: " + redactEndpoints(err));
    if (serverFault) {                                                       // Smart connect goes on with the other servers
        bad_[id] = QDateTime::currentMSecsSinceEpoch();
        if (connectSmart(err)) return;
    }
    attempt_++;
    stopWatch();
    teardownAsync(std::move(tun_), std::move(proxy_), std::move(client_), true);
    tun_.reset(); proxy_.reset(); client_.reset();
    SysProxy::restore();
    activeId_.clear();
    setState(Error, err);
}

void VpnController::setState(State s, const QString& err) {
    state_ = s; error_ = redactEndpoints(err);
    if (s == Connected) { statsTimer_.start(); clock_.start(); lastUp_ = lastDown_ = 0; upSpeed_ = downSpeed_ = 0; }
    else { statsTimer_.stop(); upSpeed_ = downSpeed_ = 0; }
    emit stateChanged();
}

void VpnController::toggle() {
    if (state_ == Connected || state_ == Connecting) { disconnectNow(); return; }
    connectAuto();
}

void VpnController::connectAuto() {
    if (connectSmart(QString())) return;
    auto* e = Store::instance().selected();
    if (!e) { emit message(Store::instance().servers.isEmpty() ? "Add a server first" : "Select a server first"); return; }
    connectTo(e->id);
}

// ------------------------------------------------------------------ Smart connect
// Every usable server: the selected one and the ones with a good last ping are tested first.
std::vector<ajk::SmartItem> VpnController::candidates() {
    auto& st = Store::instance();
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    for (auto it = bad_.begin(); it != bad_.end();) { if (now - it.value() > 5 * 60 * 1000) it = bad_.erase(it); else ++it; }
    QList<const ServerEntry*> l;
    for (const auto& e : st.servers)
        if (!e.profile.notice && !e.profile.isExpired() && e.profile.unsupportedReason().empty() && st.allowedHere(e.profile) && !bad_.contains(e.id)) l << &e;
    const QString sel = st.selectedId;
    auto rank = [&sel](const ServerEntry* e) { return e->id == sel ? -1 : e->pingMs >= 0 ? e->pingMs : e->pingMs == ServerEntry::PING_FAILED ? 2000000 : 1000000; };
    std::stable_sort(l.begin(), l.end(), [&rank](const ServerEntry* a, const ServerEntry* b) { return rank(a) < rank(b); });
    std::vector<ajk::SmartItem> out;
    for (auto* e : l) out.push_back({e->id.toStdString(), e->profile});
    return out;
}

bool VpnController::connectSmart(const QString& reason) {
    if (!Store::instance().settings.smart) return false;
    auto list = candidates();
    if (list.empty() && reason.isEmpty() && !bad_.isEmpty()) { bad_.clear(); list = candidates(); }     // all failed lately, and the user asks again
    if (list.empty()) return false;
    if (!reason.isEmpty()) emit message("This server does not work - finding another one");
    begin(QString(), std::move(list));
    return true;
}

// Addresses of all servers, looked up in the background while the PC still uses its own DNS.
std::shared_ptr<VpnController::AddressBook> VpnController::lookUp(const std::vector<ajk::SmartItem>& items) {
    auto b = std::make_shared<AddressBook>();
    auto hosts = std::make_shared<std::vector<std::string>>();
    for (auto& i : items) for (auto& h : ajk::dialHosts(i.p)) if (hosts->size() < 200 && std::find(hosts->begin(), hosts->end(), h) == hosts->end()) hosts->push_back(h);
    b->left = (int)hosts->size();
    auto next = std::make_shared<std::atomic<size_t>>(0);
    for (size_t w = 0; w < std::min<size_t>(12, hosts->size()); w++)
        std::thread([b, hosts, next] {
            for (size_t i; (i = (*next)++) < hosts->size();) {
                std::string e; std::vector<std::string> ips;
                try { ips = ajk::resolveV4((*hosts)[i], e); } catch (...) {}
                std::lock_guard<std::mutex> g(b->m);
                if (!ips.empty()) b->ips[(*hosts)[i]] = ips;
                b->left--;
            }
        }).detach();
    return b;
}

bool VpnController::hostsOf(const ajk::Profile& p, const std::shared_ptr<AddressBook>& book, std::map<std::string, std::vector<std::string>>& out) {
    if (!book) return false;
    std::lock_guard<std::mutex> g(book->m);
    for (auto& h : ajk::dialHosts(p)) { auto it = book->ips.find(h); if (it == book->ips.end()) return false; out[h] = it->second; }
    return true;
}

// smartBest() while the VPN is up. TUN mode: the test connections leave through the real adapter, to addresses known from before.
int VpnController::bestAround(const std::vector<ajk::SmartItem>& items, const std::shared_ptr<TunSession>& tun, const std::shared_ptr<AddressBook>& book, const std::function<bool()>& stopped) {
    if (!tun) return ajk::smartBest(items, stopped);
    const unsigned real = tun->realInterface();
    if (!real) return -1;                                                    // offline
    std::vector<ajk::SmartItem> use; std::vector<int> at; std::map<std::string, std::vector<std::string>> hosts;
    for (size_t i = 0; i < items.size(); i++) if (hostsOf(items[i].p, book, hosts)) { use.push_back(items[i]); at.push_back((int)i); }
    std::vector<std::string> mine;
    for (auto& h : hosts) if (!ajk::isPinned(h.first)) { ajk::pinHost(h.first, h.second); ajk::routeHostVia(h.first, real); mine.push_back(h.first); }
    const int best = use.empty() ? -1 : ajk::smartBest(use, stopped);
    for (auto& h : mine) { ajk::routeHostVia(h, 0); ajk::unpinHost(h); }
    return best < 0 ? -1 : at[(size_t)best];
}

// The server stopped answering and new connections did not help. The others are tested with the VPN still up. Nothing changes when
// none answers (then it is the PC's own internet) or when this one answers again.
void VpnController::replaceDead() {
    if (replacing_ || state_ != Connected || !client_ || QDateTime::currentMSecsSinceEpoch() < quietUntil_) { if (!replacing_) replacingNow_ = false; return; }
    replacing_ = replacingNow_ = true;
    const int attempt = attempt_;
    std::vector<ajk::SmartItem> list;
    for (auto& i : candidates()) if (QString::fromStdString(i.id) != activeId_) list.push_back(i);
    const ajk::Profile now = client_->profile();
    const int cc = Store::instance().settings.congestion;
    auto tun = tun_; auto lp = proxy_; auto book = book_;
    const bool warp = tun && Store::instance().settings.warp;
    std::atomic<int>* current = &attempt_;
    QPointer<VpnController> self(this);
    std::thread([=] {
        auto stopped = [current, attempt] { return current->load() != attempt; };
        int best = -1; bool dead = false, inPlace = false; std::shared_ptr<ajk::Client> client;
        try {
            // this server once more and all the others at the same time; its answer ends the search
            auto mine = std::make_shared<std::atomic<long>>(0);
            std::thread([mine, now] { long ms = ajk::smartMeasure(now); *mine = ms > 0 ? ms : -1; }).detach();
            const auto t0 = std::chrono::steady_clock::now();
            best = bestAround(list, tun, book, [&] { return stopped() || *mine > 0; });
            // another one works: this one gets 4.5 s in all, a slow answer is still an answer
            while (!stopped() && *mine == 0 && (best < 0 || std::chrono::steady_clock::now() - t0 < std::chrono::milliseconds(4500))) std::this_thread::sleep_for(std::chrono::milliseconds(50));
            dead = !stopped() && *mine <= 0;
            if (!dead) best = -1;
            if (best >= 0 && !stopped()) {
                const ajk::Profile& p = list[(size_t)best].p;
                // Same local port, same adapter, no moment without the VPN: only the server behind the local proxy changes.
                if (!warp && !now.isVayDns() && !p.isVayDns()) {
                    client = std::make_shared<ajk::Client>(p); client->setCongestion(cc);
                    std::map<std::string, std::vector<std::string>> hosts; std::string e;
                    inPlace = !tun || (hostsOf(p, book, hosts) && tun->switchServer(client, hosts, e));
                    if (inPlace && !stopped()) { client->enablePool(true); lp->setClient(client); }
                }
            }
        } catch (...) { best = -1; }
        if (!self) return;
        const QString id = best >= 0 ? QString::fromStdString(list[(size_t)best].id) : QString();
        QMetaObject::invokeMethod(self.data(), [self, attempt, dead, inPlace, id, client] {
            if (!self) return;
            if (attempt != self->attempt_) return;
            self->replacing_ = self->replacingNow_ = false;
            auto& st = Store::instance();
            const qint64 t = QDateTime::currentMSecsSinceEpoch();
            auto* e = st.find(id);
            if (!e) { if (dead) { self->quietUntil_ = t + 60000; logNet("the server does not answer, and no other one does"); } return; }
            logNet("the server stopped: another one is used");
            self->bad_[self->activeId_] = t;
            const QString name = QString::fromStdString(e->profile.name);
            st.selectedId = id; st.saveSoon();
            if (inPlace) {
                self->client_ = client; self->activeId_ = id; self->watchQuiet(client);
                emit self->stateChanged();
                emit self->message(QString("The server stopped - connected to %1").arg(name));
            } else self->connectTo(id);
            st.notify();
        }, Qt::QueuedConnection);
    }).detach();
}

void VpnController::connectTo(const QString& id) {
    auto* e = Store::instance().find(id);
    if (!e) return;
    if (e->profile.notice) { emit message("This entry is only a notice"); return; }
    if (e->profile.isExpired()) { emit message("This server has expired"); return; }
    std::string why = e->profile.unsupportedReason();
    if (!why.empty()) { setState(Error, QString::fromStdString(why)); return; }
    begin(id, {});
}

// id: this server. Empty: the fastest working one of pickFrom.
void VpnController::begin(const QString& id, std::vector<ajk::SmartItem> pickFrom) {
    bool wantTun = Store::instance().settings.tunMode;
    if (wantTun && !TunSession::isAdmin()) {
        if (TunSession::relaunchAsAdmin()) { emit message("Restarting as administrator for TUN mode…"); QCoreApplication::quit(); return; }
        setState(Error, "TUN mode needs administrator rights (UAC was cancelled)"); return;
    }
    if (state_ == Connected || state_ == Connecting) {
        // switch while connected: the old session is closed in the background (the window stays responsive)
        stopWatch();
        teardownAsync(std::move(tun_), std::move(proxy_), std::move(client_), true);
        tun_.reset(); proxy_.reset(); client_.reset();
        SysProxy::restore();
    }
    const bool pick = id.isEmpty();
    activeId_ = pick ? Store::instance().selectedId : id;
    picking_ = pick;
    replacing_ = replacingNow_ = false;
    int attempt = ++attempt_;
    std::shared_future<void> before = lastTeardown_;
    setState(Connecting);
    ajk::Profile prof;
    if (!pick) prof = Store::instance().find(id)->profile;
    const int cc = Store::instance().settings.congestion, port = Store::instance().settings.localPort;
    const bool udp = Store::instance().settings.udp;                // games and calls go through; off: DNS only
    const bool warp = wantTun && Store::instance().settings.warp;   // Cloudflare WARP needs TUN mode
    // Smart connect may change the server while the VPN is up: the addresses of all of them are looked up now
    book_ = Store::instance().settings.smart && wantTun ? lookUp(pick ? pickFrom : candidates()) : nullptr;
    auto book = book_;
    QPointer<VpnController> self(this);
    QString exeDir = QCoreApplication::applicationDirPath().replace('/', '\\');
    std::atomic<int>* current = &attempt_;              // the controller is a process-wide singleton
    std::thread([self, attempt, id = QString(id), prof, cc, port, wantTun, exeDir, udp, warp, before, current, pick, pickFrom, book]() mutable {
        QString err; bool fault = false; std::shared_ptr<ajk::LocalProxy> lp; std::shared_ptr<TunSession> tun; std::shared_ptr<ajk::Client> client;
        auto stopped = [current, attempt] { return current->load() != attempt; };
        if (before.valid()) before.wait();             // the old server's port / TUN adapter / VDNS tunnel are released
        if (stopped()) return;                         // clicked another server meanwhile
        // the local port / TUN adapter are taken by one session at a time (the server check before runs in parallel)
        static std::mutex startMu;
        std::unique_lock<std::mutex> g(startMu, std::defer_lock);
        try {
            if (pick) {
                const int i = ajk::smartBest(pickFrom, stopped);
                if (stopped()) return;
                if (i < 0) throw std::runtime_error("No working server found");
                prof = pickFrom[(size_t)i].p; id = QString::fromStdString(pickFrom[(size_t)i].id);
                if (!self) return;
                QMetaObject::invokeMethod(self.data(), [self, attempt, id] {
                    if (!self || attempt != self->attempt_) return;
                    self->picking_ = false; self->activeId_ = id;
                    Store::instance().selectedId = id; Store::instance().saveSoon();
                    emit self->stateChanged(); Store::instance().notify();
                }, Qt::QueuedConnection);
            }
            client = std::make_shared<ajk::Client>(prof);
            client->setCongestion(cc);
            // DNS tunnels and WARP need the server first. All others: connected at once, verify() looks behind it.
            const bool quick = !warp && !prof.isDnsLike() && !prof.isVayDns();
            if (!pick && !quick) { fault = true; client->probe("1.1.1.1", 443, 12000); fault = false; }
            client->enablePool(true);                          // ready connections: apps do not wait for handshakes
            g.lock();
            if (stopped()) return;
            lp = std::make_shared<ajk::LocalProxy>();
            lp->setUdp(udp);
            std::string e2;
            bool ok = lp->start(client, port, e2);
            // a superseded attempt may still hold the port for a moment (it is closed right after): retry up to 3 s
            for (int i = 0; !ok && port != 0 && i < 150 && !stopped(); i++) {
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
                e2.clear(); ok = lp->start(client, port, e2);
            }
            if (!ok) { err = QString::fromStdString(e2); lp.reset(); }
            else if (wantTun) {
                for (int i = 0; book && i < 60 && !stopped(); i++) {        // the address book, at most 1.2 s more
                    { std::lock_guard<std::mutex> l(book->m); if (book->left <= 0) break; }
                    std::this_thread::sleep_for(std::chrono::milliseconds(20));
                }
                tun = std::make_shared<TunSession>();
                tun->setWarp(warp);
                tun->setQuick(quick);
                if (!tun->start(client, lp, exeDir.toStdString(), e2)) { err = QString::fromStdString(e2); tun.reset(); lp->stop(); lp.reset(); }
            } else if (lp->dns()) lp->dns()->warm();
        } catch (const std::exception& ex) { err = ex.what(); if (lp) lp->stop(); lp.reset(); }
        if (stopped()) {                                // superseded while starting: close it here, before the next one starts
            if (tun) tun->stop();
            if (lp) lp->stop();
            return;
        }
        if (!self) return;
        QMetaObject::invokeMethod(self.data(), [self, attempt, id, client, lp, tun, err, fault]() { if (self) self->finishConnect(attempt, id, client, lp, tun, err, fault); }, Qt::QueuedConnection);
    }).detach();
}

void VpnController::finishConnect(int attempt, const QString& id, std::shared_ptr<ajk::Client> c, std::shared_ptr<ajk::LocalProxy> p, std::shared_ptr<TunSession> tun, const QString& err, bool serverFault) {
    if (attempt != attempt_) { teardownAsync(tun, p, c, false); return; }   // user cancelled or switched meanwhile
    if (!p) {
        if (serverFault) {                                   // Smart connect goes on with the other servers
            bad_[id] = QDateTime::currentMSecsSinceEpoch();
            if (connectSmart(err)) return;
        }
        activeId_.clear(); setState(Error, err); emit message(err); return;
    }
    proxy_ = p; tun_ = tun; client_ = c;
    only6_ = false; netSig_ = networkSignature(); pendSig_.clear();
    if (netSig_.isEmpty()) { only6_ = true; netSig_ = networkSignature(); }   // decided once: a short loss of IPv4 must not look like another network
    lastWatch_ = 0; offSince_ = 0; quietUntil_ = 0;
    verifying_ = std::make_shared<std::atomic<bool>>(false);
    netTimer_.start(); watchRoutes(true);
    auto& st = Store::instance().settings;
    if (st.setSystemProxy && !tun) SysProxy::enable(QString("127.0.0.1:%1").arg(p->port()), st.bypass);
    activeId_ = id;
    startGuard(id);
    setState(Connected);
    emit message("Connected");
    const auto& pf = c->profile();
    if (!pf.isDnsLike() && !pf.isVayDns() && !(tun && st.warp)) verify(attempt, id);
}

void VpnController::disconnectNow() {
    bool was = state_ == Connected || state_ == Connecting;
    attempt_++;
    stopWatch();
    teardownAsync(std::move(tun_), std::move(proxy_), std::move(client_), true);   // routes + adapter, proxy, VDNS: in the background
    tun_.reset(); proxy_.reset(); client_.reset();
    SysProxy::restore();
    activeId_.clear();
    setState(Idle);
    if (was) emit message("Disconnected");
}

void VpnController::applyUdp(bool on) {
    if (proxy_) proxy_->setUdp(on);
}

void VpnController::teardownAsync(std::shared_ptr<TunSession> t, std::shared_ptr<ajk::LocalProxy> p, std::shared_ptr<ajk::Client> c, bool vdns) {
    if (!t && !p && !c && !vdns) return;
    auto done = std::make_shared<std::promise<void>>();
    std::shared_future<void> before = lastTeardown_;
    lastTeardown_ = done->get_future().share();
    std::thread([t, p, c, vdns, done, before]() mutable {
        if (before.valid()) before.wait();
        try {
            if (t) t->stop();                              // routes + adapter first, then the local proxy
            if (p) p->stop();                              // open connections closed; their threads end and free it
            if (vdns) ajk::resetVayDns();                  // drop the shared VDNS tunnel (sockets + threads)
        } catch (...) {}
        t.reset(); p.reset(); c.reset();
        done->set_value();
    }).detach();
}

// Shown latency = the real round trip on an open connection (like a speed test), after an end-to-end check of the server.
// Before: the whole setup (4-6 round trips) was timed and cut by 60 %, so a 50 ms link showed 200-300 ms or a made-up value.

void VpnController::testLatency(const QString& id) {
    auto* e = Store::instance().find(id);
    if (!e || e->profile.notice) return;                       // text entry ("Subscription expired"): nothing to test
    if (e->pingMs == ServerEntry::PING_TESTING) return;        // already queued / running
    e->pingMs = ServerEntry::PING_TESTING;
    emit pingChanged(id);
    pingQueue_.enqueue(id);
    pumpPings();
}

// Latency tests run 8 at a time (a long list used to open hundreds of sockets and threads at once).
void VpnController::pumpPings() {
    while (pingRunning_ < 8 && !pingQueue_.isEmpty()) {
        QString id = pingQueue_.dequeue();
        auto* e = Store::instance().find(id);
        if (!e) { if (!revealTimer_.isActive()) revealTimer_.start(0); continue; }   // removed while queued
        pingRunning_++;
        ajk::Profile prof = e->profile;
        QPointer<VpnController> self(this);
        // the connected server shares its tunnel with every app (right after connecting all of them reconnect at once):
        // one busy moment is not a dead server, so it gets one more try before "Timeout"
        const bool mine = state_ == Connected && id == activeId_;
        // another UDP server while TUN mode is on: around the tunnel. Inside, each of its many ports would be a flow of its own.
        auto around = !mine && prof.isUdp() ? tun_ : nullptr;
        std::thread([self, id, prof, mine, around]() {
            int ms = ServerEntry::PING_FAILED;
            struct Via { std::string h; ~Via() { if (!h.empty()) { ajk::routeHostVia(h, 0); ajk::unpinHost(h); } } } via;
            if (around && !ajk::isPinned(prof.address)) {
                std::string e; const unsigned real = around->realInterface(); const auto ips = ajk::resolveV4(prof.address, e);
                if (real && !ips.empty()) { ajk::pinHost(prof.address, ips); ajk::routeHostVia(prof.address, real); via.h = prof.address; }
            }
            if (prof.unsupportedReason().empty() && !prof.isExpired()) {
                for (int attempt = 0; attempt < (mine ? 2 : 1) && ms == ServerEntry::PING_FAILED; attempt++) {
                    if (attempt) std::this_thread::sleep_for(std::chrono::milliseconds(1500));
                    try { ajk::Client c(prof); ms = (int)std::max(1L, c.latency(mine ? 10000 : 6000)); }
                    catch (...) { ms = ServerEntry::PING_FAILED; }
                }
            }
            if (!self) return;
            QMetaObject::invokeMethod(self.data(), [self, id, ms]() {
                if (!self) return;
                self->pingRunning_--;
                self->pingDone(id, ms);
                self->pumpPings();
            }, Qt::QueuedConnection);
        }).detach();
    }
}

void VpnController::testAll(const QStringList& screenOrder) {
    auto& s = Store::instance();
    if (s.servers.isEmpty()) { emit message("Add a server first"); return; }
    if (batchRunning()) return;
    // listed servers first (screen order), then the ones that are not on the list (closed subscription folders)
    QStringList ids = screenOrder;
    for (auto* e : s.visible()) if (!screenOrder.contains(e->id)) ids << e->id;
    reveal_.clear(); held_.clear();
    for (const QString& id : ids) {
        auto* e = s.find(id);
        if (!e || e->profile.notice) continue;
        batch_.insert(id);
        if (screenOrder.contains(id)) reveal_ << id;
        if (e->pingMs == ServerEntry::PING_TESTING) continue;       // already on its way
        e->pingMs = ServerEntry::PING_TESTING;
        pingQueue_.enqueue(id);
        emit pingChanged(id);
    }
    if (batch_.isEmpty()) return;
    const int mine = state_ == Connected ? pingQueue_.indexOf(activeId_) : -1;
    if (mine > 0) pingQueue_.move(mine, 0);                          // the connected server is tested first
    emit message("Testing latency…");
    emit batchChanged(true);
    revealTimer_.start(380);                                         // every spinner is seen before the first result
    pumpPings();
}

void VpnController::pingDone(const QString& id, int ms) {
    if (reveal_.contains(id)) {                                      // shown when its turn comes
        held_.insert(id, ms);
        if (!revealTimer_.isActive()) revealTimer_.start(0);
        return;
    }
    showPing(id, ms);
    if (batch_.remove(id) && batch_.isEmpty()) emit batchChanged(false);
}

void VpnController::showPing(const QString& id, int ms) {
    if (auto* e = Store::instance().find(id)) { e->pingMs = ms; Store::instance().saveSoon(); }
    emit pingChanged(id);
}

// One result per step, strictly from the top; a server further down that answered first waits.
void VpnController::revealNext() {
    bool shown = false;
    while (!reveal_.isEmpty() && !shown) {
        const QString id = reveal_.first();
        auto* e = Store::instance().find(id);
        const bool gone = !e || e->pingMs != ServerEntry::PING_TESTING;    // deleted or edited meanwhile
        if (!gone && !held_.contains(id)) break;
        reveal_.removeFirst(); batch_.remove(id);
        if (!gone) { showPing(id, held_.value(id)); shown = true; }
        held_.remove(id);
    }
    if (shown && !reveal_.isEmpty()) revealTimer_.start(130);
    if (reveal_.isEmpty()) {                                          // hidden ones that were deleted never report back
        for (const QString& id : QStringList(batch_.values())) if (!Store::instance().find(id)) batch_.remove(id);
        if (batch_.isEmpty()) emit batchChanged(false);
    }
}
