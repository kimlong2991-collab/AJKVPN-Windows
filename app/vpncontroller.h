// Connection state machine: probe the server, start the local proxy, switch the Windows system proxy.
#pragma once
#include "../core/localproxy.h"
#include "../core/netguard.h"
#include "../core/smart.h"
#include "store.h"
#include "tunmode.h"
#include <QElapsedTimer>
#include <QHash>
#include <QList>
#include <QSet>
#include <QStringList>
#include <QObject>
#include <QQueue>
#include <QTimer>
#include <atomic>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <vector>

class VpnController : public QObject {
    Q_OBJECT
public:
    enum State { Idle, Connecting, Connected, Error };
    static VpnController& instance() { static VpnController v; return v; }
    State state() const { return state_; }
    QString error() const { return error_; }
    QString activeId() const { return activeId_; }
    qint64 connectedSecs() const { return state_ == Connected ? clock_.elapsed() / 1000 : 0; }
    // with Cloudflare WARP the traffic goes through the TUN session's WireGuard, not the local proxy
    quint64 bytesUp() const { return (proxy_ ? proxy_->bytesUp() : 0) + (tun_ ? tun_->warpUp() : 0); }
    quint64 bytesDown() const { return (proxy_ ? proxy_->bytesDown() : 0) + (tun_ ? tun_->warpDown() : 0); }
    double speedUp() const { return upSpeed_; }
    double speedDown() const { return downSpeed_; }
    int localPort() const { return proxy_ ? proxy_->port() : 0; }

    bool picking() const { return state_ == Connecting && picking_; }     // Smart connect is testing the servers
    void connectTo(const QString& id);           // exactly this server (a click on it)
    void connectAuto();                          // the connect button: Smart connect's choice, or the selected server
    void disconnectNow();
    void toggle();
    void testLatency(const QString& id);
    void testAll(const QStringList& screenOrder = QStringList());   // results of the listed servers are shown one by one
    bool batchRunning() const { return !batch_.isEmpty(); }
signals:
    void stateChanged();
    void statsUpdated();
    void pingChanged(const QString& id);
    void batchChanged(bool running);             // "test all" started / every result is shown
    void message(const QString& text);
private:
    VpnController();
    State state_ = Idle;
    QString error_, activeId_;
    std::shared_ptr<ajk::LocalProxy> proxy_;
    std::shared_ptr<TunSession> tun_;
    std::shared_ptr<ajk::Client> client_;
    // network change watch: another adapter / another IPv4 address (Wi-Fi <-> LAN <-> hotspot, DHCP renew, sleep / wake)
    QTimer netTimer_;
    QString netSig_, pendSig_;                   // current network / a new one seen but not yet confirmed
    qint64 pendAt_ = 0, lastWatch_ = 0;
    qint64 offSince_ = 0;                        // when Windows last had a network
    std::shared_ptr<ajk::NetGuard> guard_;       // brings the internet back after a network change or when nothing comes back any more
    void startGuard(const QString& id);
    void stopWatch();                            // the session ends: network watch and guard
    // One click = connected: the VPN is up at once and the server is checked behind it (like v2rayNG and the phone apps)
    std::shared_ptr<std::atomic<bool>> verifying_;
    void verify(int attempt, const QString& id);
    void verifyFailed(int attempt, const QString& id, const QString& err, bool serverFault);
    void watchQuiet(const std::shared_ptr<ajk::Client>& c);
    QTimer netKick_;                             // Windows reported a route change: look now, not at the next 3 s step
    void* routeNotify_ = nullptr;
    void watchRoutes(bool on);
    void watchNetwork();
    // Smart connect
    struct AddressBook { std::mutex m; std::map<std::string, std::vector<std::string>> ips; int left = 0; };
    bool picking_ = false, replacing_ = false;
    std::atomic<bool> replacingNow_{false};      // the same for the guard: it cuts nothing while the servers are tested
    QHash<QString, qint64> bad_;                 // servers that failed: left out for 5 minutes
    qint64 quietUntil_ = 0;
    std::shared_ptr<AddressBook> book_;          // every server's addresses, looked up before the VPN is up
    std::vector<ajk::SmartItem> candidates();
    bool connectSmart(const QString& reason);    // false: Smart connect is off or has nothing to choose from
    void begin(const QString& id, std::vector<ajk::SmartItem> pickFrom);
    void replaceDead();                          // while connected: go on with another server when this one stopped
    static std::shared_ptr<AddressBook> lookUp(const std::vector<ajk::SmartItem>& items);
    static int bestAround(const std::vector<ajk::SmartItem>& items, const std::shared_ptr<TunSession>& tun, const std::shared_ptr<AddressBook>& book, const std::function<bool()>& stopped);
    static bool hostsOf(const ajk::Profile& p, const std::shared_ptr<AddressBook>& book, std::map<std::string, std::vector<std::string>>& out);
    QList<qint64> engineRestarts_;               // when the packet engine had to be started again
    bool checkTun(bool online);                  // false: the session is being rebuilt
    static QString networkSignature();
    static QString networkSignature6();
    static std::atomic<bool> only6_;                          // connected on a network without IPv4
    static void logNet(const QString& line);
    void networkChanged(const QString& why);
    QElapsedTimer clock_;
    QTimer statsTimer_;
    quint64 lastUp_ = 0, lastDown_ = 0;
    double upSpeed_ = 0, downSpeed_ = 0;
    std::atomic<int> attempt_{0};
    // Teardown of the previous session runs on a worker thread (closing many connections + removing TUN routes froze the
    // window on a server switch). Each teardown waits for the one before; a new connect waits for the last one, so the
    // local port and the TUN adapter are free before the next server takes them.
    std::shared_future<void> lastTeardown_;
public:
    void applyUdp(bool on);                                // UDP switch changed while connected
private:
    void teardownAsync(std::shared_ptr<TunSession> t, std::shared_ptr<ajk::LocalProxy> p, std::shared_ptr<ajk::Client> c, bool vdns);
    QQueue<QString> pingQueue_;
    int pingRunning_ = 0;
    void pumpPings();
    // "test all": finished results wait in held_ until their turn in reveal_ (the screen order)
    QSet<QString> batch_;                        // not shown yet
    QStringList reveal_;
    QHash<QString, int> held_;
    QTimer revealTimer_;
    void pingDone(const QString& id, int ms);
    void showPing(const QString& id, int ms);
    void revealNext();
    void setState(State s, const QString& err = QString());
    void finishConnect(int attempt, const QString& id, std::shared_ptr<ajk::Client> c, std::shared_ptr<ajk::LocalProxy> p, std::shared_ptr<TunSession> tun, const QString& err, bool serverFault);
};
