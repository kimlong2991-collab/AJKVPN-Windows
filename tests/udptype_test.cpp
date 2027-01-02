// The "UDP" server type (core/udp*.cpp). Without arguments: the parts that need no server. With a link: against a real rpanel UDP inbound
//   udptype_test "ajk://SECRET@127.0.0.1:20000?type=udp&security=none&ports=20000-20199&obfs=KEY" [seconds]
#include "../core/ajk.h"
#include "../core/udplink.h"
#include <algorithm>
#include <arpa/inet.h>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <netinet/in.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
using namespace ajk;
using Clock = std::chrono::steady_clock;
static double since(Clock::time_point t) { return std::chrono::duration<double>(Clock::now() - t).count(); }
static int bad = 0;
#define CHECK(x, ...) do { if (!(x)) { bad++; printf("FAILED line %d: %s ", __LINE__, #x); printf(__VA_ARGS__); printf("\n"); } } while (0)
static std::string why(const std::string& l) { try { Profile::parse(l); return ""; } catch (const std::exception& e) { return e.what(); } }

// A dead spot: with an app's connection open the session waits for 18 s, without one it ends after 3 s.
static void deadSpot() {
    for (const bool open : {true, false}) {
        udp::Config c; udp::Session s(c, 0, Bytes(8, 1), Bytes(32, 2), Bytes(32, 3));
        if (open) { auto st = s.openStream(); const uint8_t x[4] = {1, 2, 3, 4}; s.write(0, *st, x, 4); } else s.ask();
        int64_t t = 0;
        for (; s.dead < 0 && t < 40000000; t += 1000) while (!s.poll(t).empty()) {}
        CHECK(s.silentEnd && (open ? t > 17900000 && t < 18300000 : t > 2900000 && t < 3300000), "%s: ended after %.1f s", open ? "open" : "idle", (double)t / 1e6);
    }
}
static void profile() {
    const std::string base = "ajk://s%20x@1.2.3.4:80?type=udp&security=none&ports=";
    for (const char* r : {"10000-65535", "10000%E2%80%9365535", "10000%E2%80%9465535", "10000~65535", "10000:65535", "10000%20-%2065535"}) {
        Profile p = Profile::parse(base + r + "&obfs=ob+fs&name-cert-verify=example.com&sni=x.y#N"); int a, b; p.portRange(a, b);
        CHECK(a == 10000 && b == 65535 && p.port == 10000 && p.ports == "10000-65535" && p.obfs == "ob fs" && p.verify == "example.com" && p.sni.empty(), "%s", r);
        CHECK(p.toLink() == "ajk://s%20x@1.2.3.4:10000?type=udp&security=none&ports=10000-65535&obfs=ob+fs&name-cert-verify=example.com#N", "%s", p.toLink().c_str());
        CHECK(Profile::parse(p.toShareLink()).toLink() == p.toLink(), " ");
    }
    CHECK(Profile::parse(base + "443#x").ports == "443", " ");
    for (const char* r : {"0-5", "9-5", "1-70000", "a-b", "1-2-3", "1-"}) CHECK(!why(base + r).empty(), "%s", r);
    for (const char* n : {"localhost", "a..b", "-a.b", "a b.c"}) CHECK(!why(base + "1-9&name-cert-verify=" + pctEncode(n, "", true)).empty(), "%s", n);
    CHECK(!why("ajk://s@1.2.3.4:80?type=udp&security=tls").empty(), " ");
}
static void looks() {
    Bytes body(100); randomBytes(body.data(), body.size());
    for (int k = 1; k < udp::LOOK_COUNT; k++) {
        udp::LookPath p(k); const Bytes w = p.wrap(body), h = p.hello();
        const long at = k == udp::LOOK_QUIC ? 9 : udp::lookStrip(k, w.data(), w.size());      // QUIC: ours carry a connection number, the server's do not
        CHECK(at > 0 && w.size() - (size_t)at == body.size() && memcmp(&w[(size_t)at] + 1, &body[1], 99) == 0, "%s", udp::LOOK_NAME[k]);
        CHECK(!h.empty(), "%s", udp::LOOK_NAME[k]);
    }
    uint32_t key[8]; Bytes m(32, 7), q(60, 3), o = q; udp::maskKey(m, key);
    udp::mask(key, q.data(), q.size()); CHECK(q != o, " "); udp::mask(key, q.data(), q.size()); CHECK(q == o, " ");
}

// 8 bytes = how much it sends; 0 = it counts what comes and answers with the sum. UDP: an echo.
static int tcpPort, udpPort; static std::string backIp = "127.0.0.1";
static void servers() {
    if (const char* b = getenv("AJK_BACK")) backIp = b;
    sockaddr_in a{}; a.sin_family = AF_INET; inet_pton(AF_INET, backIp.c_str(), &a.sin_addr); socklen_t l = sizeof a;
    int s = socket(AF_INET, SOCK_STREAM, 0), u = socket(AF_INET, SOCK_DGRAM, 0);
    bind(s, (sockaddr*)&a, l); listen(s, 256); getsockname(s, (sockaddr*)&a, &l); tcpPort = ntohs(a.sin_port);
    a.sin_port = 0; bind(u, (sockaddr*)&a, l); getsockname(u, (sockaddr*)&a, &l); udpPort = ntohs(a.sin_port);
    std::thread([u] { char b[65536]; for (;;) { sockaddr_in f; socklen_t l = sizeof f; long n = recvfrom(u, b, sizeof b, 0, (sockaddr*)&f, &l); if (n > 0) sendto(u, b, (size_t)n, 0, (sockaddr*)&f, l); } }).detach();
    std::thread([s] { for (;;) { int c = accept(s, nullptr, nullptr); if (c < 0) continue; std::thread([c] {
        uint8_t h[8]; if (recv(c, h, 8, MSG_WAITALL) != 8) { close(c); return; }
        uint64_t n = 0; for (int i = 0; i < 8; i++) n = n << 8 | h[i];
        std::vector<uint8_t> b(65536); for (size_t i = 0; i < b.size(); i++) b[i] = (uint8_t)(i * 7);
        if (!n) { uint64_t k = 0; long r; while ((r = recv(c, b.data(), b.size(), 0)) > 0) k += (uint64_t)r; const std::string t = std::to_string(k); send(c, t.data(), t.size(), MSG_NOSIGNAL); }
        while (n > 0) { long r = send(c, b.data(), std::min<uint64_t>(n, b.size()), MSG_NOSIGNAL); if (r <= 0) break; n -= (uint64_t)r; }
        close(c); }).detach(); } }).detach();
}
static uint64_t down(Client& c, uint64_t n, std::atomic<uint64_t>* got = nullptr, double secs = 0) {
    TunnelPtr t = c.openTcp(backIp, tcpPort);
    uint8_t h[8]; for (int i = 0; i < 8; i++) h[i] = (uint8_t)(n >> (56 - 8 * i));
    t->send(h, 8);
    uint64_t at = 0; Bytes d; const auto t0 = Clock::now();
    while (t->recv(d)) {
        for (size_t i = 0; i < d.size(); i++) if (d[i] != (uint8_t)((at + i) % 65536 * 7)) throw IoError("wrong byte");
        at += d.size(); if (got) *got += d.size();
        if (secs > 0 && since(t0) > secs) return at;
    }
    if (at != n) throw IoError("only " + std::to_string(at));
    return at;
}
static uint64_t up(Client& c, uint64_t n) {
    TunnelPtr t = c.openTcp(backIp, tcpPort);
    uint8_t h[8] = {0}; t->send(h, 8); Bytes b(100000, 5), d;
    for (uint64_t k = n; k;) { const size_t x = std::min<uint64_t>(k, b.size()); t->send(b.data(), x); k -= x; }
    t->sendEof();
    std::string r; while (t->recv(d)) r.append(d.begin(), d.end());
    return std::stoull("0" + r);
}
static void game(Client& c, double secs, const char* what) {
    TunnelPtr t = c.openUdp(backIp, udpPort); t->lowLatency();
    std::atomic<bool> over{false}; std::vector<double> ms; std::mutex m; const auto t0 = Clock::now();
    std::thread rd([&] { Bytes d; while (t->recv(d)) { double a; memcpy(&a, d.data(), 8); std::lock_guard<std::mutex> l(m); ms.push_back((since(t0) - a) * 1000); } });
    int sent = 0;
    while (since(t0) < secs) { Bytes p(90); const double a = since(t0); memcpy(p.data(), &a, 8); t->send(p.data(), p.size()); sent++; std::this_thread::sleep_for(std::chrono::milliseconds(16)); }
    std::this_thread::sleep_for(std::chrono::milliseconds(500)); t->close(); rd.join();
    std::sort(ms.begin(), ms.end());
    if (ms.empty()) { CHECK(false, "no game packet came back"); return; }
    printf("%s: %d of %d packets, %.1f ms, 95 of 100 under %.1f ms, longest %.0f ms\n", what, (int)ms.size(), sent, ms[ms.size() / 2], ms[ms.size() * 95 / 100], ms.back());
}

int main(int argc, char** argv) {
    setvbuf(stdout, nullptr, _IOLBF, 0);
    profile(); deadSpot(); looks();
    if (argc < 2) { printf(bad ? "%d FAILED\n" : "udp type: link, looks and packet mask OK\n", bad); return bad != 0; }
    servers();
    Profile p = Profile::parse(argv[1]); const double secs = argc > 2 ? atof(argv[2]) : 0;
    try {
        if (secs > 0) {                                            // speed, second by second, with a game beside it at the end
            Client c(p); std::atomic<uint64_t> got{0}, last{0}; std::atomic<bool> over{false};
            auto t0 = Clock::now(); down(c, 3000); printf("first page %.0f ms, %s\n", since(t0) * 1000, c.debugState().c_str());
            std::vector<std::thread> a; for (int i = 0; i < 4; i++) a.emplace_back([&] { while (!over) try { down(c, 1ull << 40, &got, secs); over = true; } catch (const std::exception& e) { if (!over) printf("connection: %s\n", e.what()); std::this_thread::sleep_for(std::chrono::milliseconds(200)); } });
            std::string line; for (double s = 1; s <= secs; s++) { std::this_thread::sleep_for(std::chrono::seconds(1)); const uint64_t g = got; line += std::to_string((g - last) * 8 / 1000000) + " "; last = g; }
            for (auto& x : a) x.join();
            printf("Mbit/s each second: %s\naverage %.0f Mbit/s, %s\n", line.c_str(), (double)got * 8e-6 / secs, c.debugState().c_str());
            game(c, 4, "game alone");
            return 0;
        }
        Client c(p);
        auto t0 = Clock::now(); down(c, 3000); printf("first page %.1f ms, latency %ld ms\n", since(t0) * 1000, c.latency(4000));
        t0 = Clock::now(); down(c, 200u << 20); printf("200 MB down: %.0f Mbit/s\n", 200 * 8.39 / since(t0));
        t0 = Clock::now(); { const uint64_t k = up(c, 100u << 20); CHECK(k == 100u << 20, "%llu", (unsigned long long)k); } printf("100 MB up: %.0f Mbit/s\n", 100 * 8.39 / since(t0));
        t0 = Clock::now(); { std::vector<std::thread> a; for (int i = 0; i < 60; i++) a.emplace_back([&c, i] { try { down(c, 1 + (uint64_t)i * 77777); const uint64_t k = up(c, (uint64_t)i * 30001); CHECK(k == (uint64_t)i * 30001, "%d", i); } catch (const std::exception& e) { CHECK(false, "%d %s", i, e.what()); } }); for (auto& t : a) t.join(); }
        printf("60 connections at once, down and up: %.1f s\n", since(t0));
        for (size_t n : {1, 500, 1400, 9000, 40000}) { TunnelPtr t = c.openUdp(backIp, udpPort); Bytes b(n, 9), d; t->send(b.data(), n); CHECK(t->recv(d) && d == b, "%zu", n); }
        { std::atomic<bool> over{false}; std::thread dl([&] { while (!over) try { down(c, 1ull << 40, nullptr, 3); } catch (...) {} }); game(c, 3, "game beside a download"); over = true; dl.join(); }
        try { TunnelPtr t = c.openTcp("127.0.0.1", 9); t->awaitConnected(); CHECK(false, "closed port"); } catch (const IoError& e) { CHECK(std::string(e.what()).find("remote connect") != std::string::npos, "%s", e.what()); }
        {   // the network changes three times in a download: not one connection may be cut
            std::atomic<uint64_t> got{0}; std::string e; std::thread dl([&] { try { down(c, 1ull << 40, &got, 4); } catch (const std::exception& x) { e = x.what(); } });
            for (int i = 0; i < 3; i++) { std::this_thread::sleep_for(std::chrono::seconds(1)); const uint64_t a = got; c.resetConnections(); std::this_thread::sleep_for(std::chrono::milliseconds(300)); CHECK(got > a, "stands still after change %d", i); }
            dl.join(); CHECK(e.empty(), "%s", e.c_str()); printf("3 network changes: the download went on (%.0f MB)\n", (double)got / 1e6);
        }
        printf("%s\n", c.debugState().c_str());
        auto fails = [&](Profile q, const char* part) { try { Client x(q); down(x, 10); CHECK(false, "%s", part); } catch (const std::exception& e) { CHECK(std::string(e.what()).find(part) != std::string::npos, "%s", e.what()); printf("  \"%s\"\n", e.what()); } };
        Profile q = p; q.verify = "wrong.example.com"; fails(q, "Name verify failed");
        q = p; q.secret = "nobody"; fails(q, "did not answer");
    } catch (const std::exception& e) { CHECK(false, "%s", e.what()); }
    printf(bad ? "%d FAILED\n" : "all OK\n", bad);
    _exit(bad != 0);
}
