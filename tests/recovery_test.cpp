// Linux: ./recovery_test     The internet comes back by itself: network changes, a path that dies without a word, a server that swallows
// everything while a DNS tunnel opens, connections whose app is gone.
#include "testnet.h"
#include "../core/netguard.h"
#include "../core/smart.h"

static int bad = 0;
static void check(bool ok, const std::string& what) { printf("%s  %s\n", ok ? "ok  " : "FAIL", what.c_str()); fflush(stdout); if (!ok) bad++; }
static std::string secs(double ms) { char b[32]; snprintf(b, sizeof b, "%.1f s", ms / 1000); return b; }

struct Session {
    std::shared_ptr<ajk::Client> c; std::shared_ptr<ajk::LocalProxy> p = std::make_shared<ajk::LocalProxy>(); std::shared_ptr<ajk::NetGuard> g = std::make_shared<ajk::NetGuard>();
    std::atomic<bool> online{true}; std::atomic<int> resets{0};
    explicit Session(const std::string& link) {
        c = std::make_shared<ajk::Client>(ajk::Profile::parse(link)); c->enablePool(true);
        std::string e; p->start(c, 0, e); p->dns()->warm();
        g->up = [this] { return (int64_t)p->bytesUp() + (int64_t)p->requests() * 64; }; g->down = [this] { return (int64_t)p->bytesDown(); };
        g->failing = [this] { return c->failing() || p->dns()->failing(); }; g->online = [this] { return online.load(); }; g->busy = [] { return false; }; g->dead = [] {};
        g->check = [this](int ms) { return ajk::serverTrouble(c->profile(), ms).empty(); };
        g->reset = [this] { resets++; c->resetConnections(); p->resetFlows(); };
        g->start();
    }
    // how long until an app gets an answer (new connections, 1 s each)
    double back(int most) {
        auto t0 = Clock::now();
        while (msSince(t0) < most) {
            int s = socksOpen(p->port(), 1, 80);
            if (s >= 0) { timeval tv{1, 0}; setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv); char b[8]; sendAll(s, "hello", 5); const bool ok = recv(s, b, 5, MSG_WAITALL) == 5; close(s); if (ok) return msSince(t0); }
            sleepMs(30);
        }
        return -1;
    }
    bool calm(int most) { auto t0 = Clock::now(); while (msSince(t0) < most) { if (!g->recovering() && !g->changed()) return true; sleepMs(20); } return false; }
};

int main() {
    Servers& srv = *new Servers;
    const std::string v2 = "ajk://11111111-2222-3333-4444-555555555555@127.0.0.1:", aj = "ajk://test-secret@127.0.0.1:";
    struct Kind { const char* name; std::string a, b; } kinds[] = {
        {"V2RAY ws", v2, "?type=v2ray&proto=vless&net=ws&security=none&path=%2Fv"}, {"V2RAY tcp", v2, "?type=v2ray&proto=vless&net=tcp&security=none"},
        {"AJK ws", aj, "?type=ws&security=none&path=%2Fajk"}, {"AJK xhttp", aj, "?type=xhttp&security=none&path=%2Fajkx"}};
    for (auto& k : kinds) {
        Link& l = *new Link(srv.port, 15); Session& s = *new Session(k.a + std::to_string(l.port) + k.b); const std::string n = k.name;
        check(s.back(5000) >= 0, n + ": internet");
        l.change(); s.g->change();
        double ms = s.back(10000); check(ms >= 0 && ms < 3000, n + ": network change, internet back after " + secs(ms)); check(s.calm(10000), n + ": calm again");
        // reported before the new network carries anything, a second change in the same second, then nothing is reported any more
        l.black = true; l.change(); s.g->change(); sleepMs(400); s.g->change(); sleepMs(3000); l.change(); l.black = false;
        ms = s.back(15000); check(ms >= 0 && ms < 6000, n + ": network ready 3.4 s late, internet back after " + secs(ms)); check(s.calm(15000), n + ": calm again");
        l.black = true; l.change(); s.online = false; sleepMs(2500); l.change(); l.black = false; s.online = true; s.g->change();
        ms = s.back(10000); check(ms >= 0 && ms < 4000, n + ": offline and back, internet back after " + secs(ms)); check(s.calm(10000), n + ": calm again");
        const int open = ajk::openConnections("127.0.0.1"); check(open < 30, n + ": " + std::to_string(open) + " connections open");
        s.g->stop(); s.p->stop(); s.c->enablePool(false);
    }
    {   // nobody reports anything: the path dies, apps go on asking
        Link& l = *new Link(srv.port, 5); Session& s = *new Session(kinds[0].a + std::to_string(l.port) + kinds[0].b); s.back(5000);
        std::atomic<bool> go{true}; std::thread apps([&] { while (go) { int f = socksOpen(s.p->port(), 1, 80); if (f >= 0) { sendAll(f, "hello", 5); sleepMs(400); close(f); } } });
        sleepMs(3000); const int before = s.resets; check(before == 0, "a working connection is never cut");
        l.black = true; l.change(); auto t0 = Clock::now(); while (!s.g->recovering() && msSince(t0) < 40000) sleepMs(50);
        check(s.g->recovering(), "the path died without a word: noticed after " + secs(msSince(t0)));
        l.change(); l.black = false; go = false; apps.join(); const double ms = s.back(15000); check(ms >= 0, "internet back after " + secs(ms));
        s.g->stop(); s.p->stop(); s.c->enablePool(false);
    }
    {   // the server takes the connection and says nothing while the lookups' tunnel opens
        Link& l = *new Link(srv.port, 5); l.black = true;
        auto c = std::make_shared<ajk::Client>(ajk::Profile::parse(kinds[2].a + std::to_string(l.port) + kinds[2].b)); auto d = ajk::DnsProxy::make([c] { return c; }); d->warm(); sleepMs(300);
        l.change(); l.black = false;
        const uint8_t q[] = {1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'a', 0, 0, 1, 0, 1}; std::atomic<bool> got{false}; auto t0 = Clock::now();
        for (int i = 0; !got && msSince(t0) < 15000; i++) { Bytes x(q, q + sizeof q); x[13] = (uint8_t)('a' + i % 26); d->query(x, [&got](const Bytes&) { got = true; }); sleepMs(200); }
        check(got, "lookups work again after " + secs(msSince(t0)) + " although a tunnel hangs"); sleepMs(200); d->stop();
    }
    {   // the app is gone, the server never answers
        Servers& mute = *new Servers; mute.mode = 2; ajk::LocalProxy::lingerMs = 1000; Session& s = *new Session(kinds[0].a + std::to_string(mute.port) + kinds[0].b); s.g->stop(); sleepMs(300);
        for (int i = 0; i < 30; i++) { int f = socksOpen(s.p->port(), 1, 80); sendAll(f, "hello", 5); shutdown(f, SHUT_WR); }
        sleepMs(300); const int most = s.p->activeFlows(); sleepMs(3000); check(most >= 25 && s.p->activeFlows() == 0, "abandoned connections: " + std::to_string(most) + " -> " + std::to_string(s.p->activeFlows()));
        check(!ajk::serverTrouble(s.c->profile(), 1500).empty(), "a server that carries nothing is found out");
    }
    for (const bool flows : {true, false}) {   // the question stays unanswered (a full line, a blocked test site) while a game or a download still receives
        auto g = std::make_shared<ajk::NetGuard>(); std::atomic<int> cuts{0}; std::atomic<int64_t> d{1};
        g->up = [&] { return d + 1; }; g->down = [&, flows] { return flows ? ++d : d.load(); }; g->failing = [&] { return cuts == 0; }; g->online = [] { return true; }; g->busy = [] { return false; }; g->dead = [] {};
        g->check = [&](int) { sleepMs(50); return cuts > 0; }; g->reset = [&] { cuts++; };
        g->start(); sleepMs(7000);
        check(flows == (cuts == 0), flows ? "the apps still receive: nothing is cut" : "nothing comes any more: cut and opened anew"); g->stop(); sleepMs(2500);
    }
    printf(bad ? "%d FAILED\n" : "all ok\n", bad); fflush(stdout); _exit(bad);
}
