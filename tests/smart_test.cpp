// Linux: ./smart_test     Smart connect (which server works, which is the fastest), DNS through one tunnel, a game whose server
// drops every connection, and going on with another server while the local proxy runs.
#include "testnet.h"
#include "../core/dnsproxy.h"
#include "../core/smart.h"
#include <cstdlib>

static int bad = 0;
static void check(bool ok, const std::string& what) { printf("%s  %s\n", ok ? "ok  " : "FAIL", what.c_str()); fflush(stdout); if (!ok) bad++; }
static std::string num(double v) { return std::to_string((long)v); }
static const bool slowPc = getenv("CI") != nullptr;                  // times on a shared CI machine are only printed
static void quick(double ms, double most, const std::string& what) { check(ms >= 0 && (slowPc || ms <= most), what + ": " + num(ms) + " ms"); }

static std::string v2(int port, const char* net = "ws") { return "ajk://11111111-2222-3333-4444-555555555555@127.0.0.1:" + std::to_string(port) + "?type=v2ray&proto=vless&net=" + net + "&security=none&path=%2Fv"; }
static std::string ajkws(int port) { return "ajk://test-secret@127.0.0.1:" + std::to_string(port) + "?type=ws&security=none&path=%2Fajk"; }

static Bytes question(const std::string& name, int type, int id) {
    Bytes q{(uint8_t)(id >> 8), (uint8_t)id, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0};
    size_t i = 0; while (i < name.size()) { size_t e = name.find('.', i); if (e == std::string::npos) e = name.size(); q.push_back((uint8_t)(e - i)); q.insert(q.end(), name.begin() + (long)i, name.begin() + (long)e); i = e + 1; }
    for (uint8_t b : {0, type >> 8, type & 255, 0, 1}) q.push_back(b);
    return q;
}
struct Asked { double ms = -1; Bytes r; };
static Asked ask(const std::shared_ptr<ajk::DnsProxy>& d, const Bytes& q, int wait = 9000) {
    struct S { std::mutex m; std::condition_variable cv; bool got = false; Bytes r; }; auto s = std::make_shared<S>(); auto t0 = Clock::now();
    d->query(q, [s](const Bytes& r) { { std::lock_guard<std::mutex> l(s->m); s->got = true; s->r = r; } s->cv.notify_all(); });
    std::unique_lock<std::mutex> l(s->m); Asked a;
    if (s->cv.wait_for(l, std::chrono::milliseconds(wait), [&] { return s->got; })) { a.ms = msSince(t0); a.r = s->r; }
    return a;
}

static void dns() {
    for (int kind = 0; kind < 2; kind++) {
        Servers& srv = *new Servers; Link& link = *new Link(srv.port, 40);   // their threads outlive this function
        auto cl = std::make_shared<ajk::Client>(ajk::Profile::parse(kind ? ajkws(link.port) : v2(link.port)));
        cl->enablePool(true);
        auto d = ajk::DnsProxy::make([cl] { return cl; });
        const std::string n = kind ? "DNS, AJK ws: " : "DNS, V2RAY ws: ";
        d->warm(); sleepMs(700);
        Asked a = ask(d, question("one.example", 1, 0x1234));
        quick(a.ms, 130, n + "new name"); check(a.r.size() > 12 && a.r[0] == 0x12 && a.r[1] == 0x34, n + "the id of the question comes back");
        a = ask(d, question("OnE.example", 1, 7)); quick(a.ms, 5, n + "same name again (cache)"); check(a.r.size() > 13 && a.r[13] == 'O', n + "case of the question kept");
        const int before = srv.dnsAsked;
        std::atomic<int> got{0}; for (int i = 0; i < 20; i++) d->query(question("many.example", 1, i), [&](const Bytes&) { got++; });
        sleepMs(400); check(got == 20 && srv.dnsAsked - before == 1, n + "20 equal questions -> " + num(srv.dnsAsked - before) + " lookup, " + num(got) + " answers");
        a = ask(d, question("one.example", 28, 9)); quick(a.ms, 5, n + "AAAA at once"); check(a.r.size() > 12 && a.r[7] == 0, n + "AAAA has no address");
        a = ask(d, question("one.example", 65, 9)); quick(a.ms, 5, n + "HTTPS record at once");
        check(srv.udpFlows <= 2, n + num(srv.udpFlows) + " tunnels for all lookups");
        srv.killAll(); sleepMs(50);
        a = ask(d, question("after.example", 1, 3)); quick(a.ms, 1600, n + "right after the server dropped everything");
        d->stop();
    }
}

static void game() {
    struct C { std::string name, link; }; Servers& srv = *new Servers; Link& link = *new Link(srv.port, 40);   // their threads outlive this function
    for (const C& c : {C{"V2RAY ws", v2(link.port)}, C{"AJK ws", ajkws(link.port)}, C{"AJK xhttp", "ajk://test-secret@127.0.0.1:" + std::to_string(link.port) + "?type=xhttp&security=none&path=%2Fajkx"}}) {
        auto cl = std::make_shared<ajk::Client>(ajk::Profile::parse(c.link)); auto lp = std::make_shared<ajk::LocalProxy>(); std::string err;
        lp->start(cl, 0, err); cl->enablePool(true); sleepMs(700);
        Game g = play(lp->port(), 360, [&](int i) { if (i == 180) srv.killAll(); });
        quick(g.gap, 700, c.name + ": longest pause of a game when the server drops every connection");
        check(g.answered > g.sent * 80 / 100, c.name + ": game packets answered " + num(g.answered) + "/" + num(g.sent));
        lp->stop();
    }
}

static void smart() {
    Servers &fast = *new Servers, &slow = *new Servers, &closes = *new Servers, &silent = *new Servers, &web = *new Servers; closes.mode = 1; silent.mode = 2; web.webDelay = 400;
    Link &f = *new Link(fast.port, 30), &s = *new Link(slow.port, 90), &c = *new Link(closes.port, 5), &n = *new Link(silent.port, 5), &w = *new Link(web.port, 5), &dead = *new Link(1, 5), &black = *new Link(fast.port, 5); black.black = true;
    auto it = [](const char* id, const std::string& l) { return ajk::SmartItem{id, ajk::Profile::parse(l)}; };
    std::vector<ajk::SmartItem> v = {it("closes", v2(c.port)), it("silent", v2(n.port)), it("dead", v2(dead.port)), it("black", ajkws(black.port)), it("slow", v2(s.port)), it("busy", v2(w.port)), it("fast", ajkws(f.port)), it("wrong password", "ajk://nope@127.0.0.1:" + std::to_string(f.port) + "?type=ws&security=none&path=%2Fajk")};
    auto go = [] { return false; };
    long ms = ajk::smartMeasure(v[6].p); quick(ms, 100, "one server on a 60 ms link");
    check(ajk::smartMeasure(v[0].p) < 0, "a server that closes after the login does not count");
    auto t0 = Clock::now(); int i = ajk::smartBest(v, go);
    check(i >= 0 && v[(size_t)i].id == "fast", "picked: " + (i < 0 ? "none" : v[(size_t)i].id)); quick(msSince(t0), 3000, "time to pick among 8, 5 of them broken");
    std::vector<ajk::SmartItem> none = {v[0], v[1], v[2], v[3]};
    t0 = Clock::now(); check(ajk::smartBest(none, go) == -1, "no server works -> none"); quick(msSince(t0), 9500, "time to find that out");
    t0 = Clock::now(); check(ajk::smartBest(none, [&] { return msSince(t0) > 300; }) == -1 && msSince(t0) < 700, "stops when the user cancels");

    auto a = std::make_shared<ajk::Client>(v[4].p), b = std::make_shared<ajk::Client>(v[6].p); auto lp = std::make_shared<ajk::LocalProxy>(); std::string err;
    lp->start(a, 0, err); a->enablePool(true); sleepMs(600); check(firstByte(lp->port()) > 0, "first server carries traffic");
    slow.killAll(); s.black = true; b->enablePool(true); lp->setClient(b); sleepMs(400);
    quick(firstByte(lp->port()), 110, "first byte after going on with another server, same local port");
    lp->stop();
}

int main() { dns(); game(); smart(); printf(bad ? "%d FAILED\n" : "all ok\n", bad); fflush(stdout); _exit(bad ? 1 : 0); }
