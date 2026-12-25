// In-process test servers + a delayed link (Linux only).
#pragma once
#include "../core/localproxy.h"
#include "../core/crypto.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <deque>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>
#ifndef READY
#define READY(c) (c)->enablePool(true)
#endif
using Bytes = std::vector<uint8_t>;
using Clock = std::chrono::steady_clock;
inline void sleepMs(int ms) { std::this_thread::sleep_for(std::chrono::milliseconds(ms)); }
inline double msSince(Clock::time_point t) { return std::chrono::duration<double, std::milli>(Clock::now() - t).count(); }
inline int listenAny(int& port) {
    int s = socket(AF_INET, SOCK_STREAM, 0); sockaddr_in a{}; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(0x7f000001);
    bind(s, (sockaddr*)&a, sizeof a); listen(s, 256); socklen_t l = sizeof a; getsockname(s, (sockaddr*)&a, &l); port = ntohs(a.sin_port); return s;
}
inline int dial(int port) {
    int s = socket(AF_INET, SOCK_STREAM, 0); sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = htons(port); a.sin_addr.s_addr = htonl(0x7f000001);
    int one = 1; setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    if (connect(s, (sockaddr*)&a, sizeof a)) { close(s); return -1; }
    return s;
}
inline bool sendAll(int s, const void* d, size_t n) { const char* p = (const char*)d; while (n) { ssize_t r = send(s, p, n, MSG_NOSIGNAL); if (r <= 0) return false; p += r; n -= r; } return true; }

// a TCP relay with a one-way delay (and the round trip of the TCP handshake)
struct Link {
    int port = 0; std::atomic<int> conns{0}; std::atomic<bool> black{false}; std::atomic<int> gen{0};
    // the PC moved to another network: everything open so far is swallowed without a word
    void change() { gen++; }
    Link(int target, int oneWay) {
        int ls = listenAny(port);
        std::thread([this, ls, target, oneWay] {
            for (;;) {
                int a = accept(ls, nullptr, nullptr); if (a < 0) return;
                int one = 1; setsockopt(a, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
                conns++; const int g = gen;
                std::thread([this, a, target, oneWay, g] {
                    sleepMs(2 * oneWay);
                    int b = dial(target); if (b < 0) { shutdown(a, SHUT_RDWR); return; }
                    std::thread([this, a, b, oneWay, g] { pump(b, a, oneWay, g); }).detach();
                    pump(a, b, oneWay, g);
                }).detach();
            }
        }).detach();
    }
    void pump(int from, int to, int oneWay, int g) {
        struct It { Bytes d; Clock::time_point at; };
        struct Q { std::mutex m; std::condition_variable cv; std::deque<It> q; bool end = false; };
        auto q = std::make_shared<Q>();
        std::thread([this, q, to, g] {
            for (;;) {
                It it; { std::unique_lock<std::mutex> l(q->m); q->cv.wait(l, [&] { return q->end || !q->q.empty(); }); if (q->q.empty()) break; it = std::move(q->q.front()); q->q.pop_front(); }
                std::this_thread::sleep_until(it.at);
                if (!black && gen == g) sendAll(to, it.d.data(), it.d.size());
            }
            if (!black && gen == g) shutdown(to, SHUT_RDWR);
        }).detach();
        uint8_t b[16384]; ssize_t n;
        while ((n = recv(from, b, sizeof b, 0)) > 0) { { std::lock_guard<std::mutex> l(q->m); q->q.push_back({Bytes(b, b + n), Clock::now() + std::chrono::milliseconds(oneWay)}); } q->cv.notify_one(); }
        sleepMs(oneWay); { std::lock_guard<std::mutex> l(q->m); q->end = true; } q->cv.notify_one();
    }
};

// byte pipe
struct Pipe {
    std::mutex m; std::condition_variable cv; std::deque<uint8_t> q; bool end = false;
    void put(const uint8_t* d, size_t n) { { std::lock_guard<std::mutex> l(m); q.insert(q.end(), d, d + n); } cv.notify_all(); }
    void close() { { std::lock_guard<std::mutex> l(m); end = true; } cv.notify_all(); }
    bool get(uint8_t* d, size_t n) { std::unique_lock<std::mutex> l(m); cv.wait(l, [&] { return end || q.size() >= n; }); if (q.size() < n) return false; for (size_t i = 0; i < n; i++) { d[i] = q.front(); q.pop_front(); } return true; }
    size_t some(uint8_t* d, size_t max) { std::unique_lock<std::mutex> l(m); cv.wait(l, [&] { return end || !q.empty(); }); size_t n = std::min(max, q.size()); for (size_t i = 0; i < n; i++) { d[i] = q.front(); q.pop_front(); } return n; }
};

struct Servers {
    int port = 0;
    std::atomic<int> late{0};                 // ready connections kept longer than Xray's 4 s
    std::atomic<int> mode{0};                 // 0 works, 1 closes after the login, 2 never answers
    std::atomic<int> dnsAsked{0}, udpFlows{0}, tcpFlows{0};
    std::atomic<int> webDelay{0};
    std::mutex liveMu; std::vector<int> live;
    struct X { Pipe in; std::map<unsigned long, Bytes> wait; unsigned long next = 0; std::mutex m; };
    std::mutex xm; std::map<std::string, std::shared_ptr<X>> xs;
    Servers() {
        int ls = listenAny(port);
        std::thread([this, ls] { for (;;) { int c = accept(ls, nullptr, nullptr); if (c < 0) return; int one = 1; setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
            { std::lock_guard<std::mutex> l(liveMu); live.push_back(c); }
            std::thread([this, c] { serve(c); { std::lock_guard<std::mutex> l(liveMu); live.erase(std::remove(live.begin(), live.end(), c), live.end()); } close(c); }).detach(); } }).detach();
    }
    void killAll() { std::lock_guard<std::mutex> l(liveMu); for (int c : live) shutdown(c, SHUT_RDWR); }

    using In = std::function<bool(uint8_t*, size_t)>;             // exactly n bytes
    using Some = std::function<long(uint8_t*, size_t)>;           // what is there
    using Out = std::function<bool(const uint8_t*, size_t)>;

    void serve(int c) {
        uint8_t first; pollfd p{c, POLLIN, 0};
        if (poll(&p, 1, 10000) <= 0 || recv(c, &first, 1, MSG_PEEK) != 1) return;
        In in = [c](uint8_t* d, size_t n) { while (n) { ssize_t r = recv(c, d, n, 0); if (r <= 0) return false; d += r; n -= r; } return true; };
        Some some = [c](uint8_t* d, size_t n) { return (long)recv(c, d, n, 0); };
        Out out = [c](const uint8_t* d, size_t n) { return sendAll(c, d, n); };
        if (first == 0) { vless(in, some, out); return; }
        for (;;) {
            std::string h; uint8_t b; while (h.size() < 8192 && (h.size() < 4 || h.compare(h.size() - 4, 4, "\r\n\r\n"))) { if (!in(&b, 1)) return; h += (char)b; }
            const std::string path = h.substr(h.find(' ') + 1, h.find(' ', h.find(' ') + 1) - h.find(' ') - 1);
            if (path.rfind("/ajkx/", 0) == 0) {
                std::string rest = path.substr(6), sid = rest.substr(0, rest.find('/'));
                std::shared_ptr<X> x; { std::lock_guard<std::mutex> l(xm); auto& e = xs[sid]; if (!e) e = std::make_shared<X>(); x = e; }
                if (h[0] == 'G') {
                    std::string r = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"; sendAll(c, r.data(), r.size());
                    Out chunk = [c](const uint8_t* d, size_t n) { char s[20]; int k = snprintf(s, sizeof s, "%zx\r\n", n); Bytes f(s, s + k); f.insert(f.end(), d, d + n); f.push_back('\r'); f.push_back('\n'); return sendAll(c, f.data(), f.size()); };
                    ajkSrv([x](uint8_t* d, size_t n) { return x->in.get(d, n); }, chunk);
                    return;
                }
                unsigned long seq = strtoul(rest.c_str() + sid.size() + 1, nullptr, 10); size_t cl = h.find("Content-Length: "); size_t n = strtoul(h.c_str() + cl + 16, nullptr, 10);
                Bytes d(n); if (n && !in(d.data(), n)) return;
                { std::lock_guard<std::mutex> l(x->m); x->wait[seq] = d; for (auto it = x->wait.find(x->next); it != x->wait.end(); it = x->wait.find(x->next)) { x->in.put(it->second.data(), it->second.size()); x->wait.erase(it); x->next++; } }
                std::string r = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"; if (!sendAll(c, r.data(), r.size())) return;
                continue;
            }
            size_t k = h.find("Sec-WebSocket-Key: "); std::string r = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n";
            const bool ws = k != std::string::npos;
            if (ws) { std::string a = h.substr(k + 19, h.find("\r\n", k) - k - 19) + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"; r += "Sec-WebSocket-Accept: " + ajk::base64Encode(ajk::sha1((const uint8_t*)a.data(), a.size())) + "\r\n"; }
            r += "\r\n"; sendAll(c, r.data(), r.size());
            auto cur = std::make_shared<Bytes>(); auto off = std::make_shared<size_t>(0);
            Some wsome = [in, cur, off](uint8_t* d, size_t n) -> long {
                while (*off >= cur->size()) {
                    uint8_t x[8]; if (!in(x, 2)) return 0; size_t l = x[1] & 127; int op = x[0] & 15;
                    if (l == 126) { if (!in(x, 2)) return 0; l = x[0] << 8 | x[1]; } else if (l == 127) { if (!in(x, 8)) return 0; l = 0; for (int i = 0; i < 8; i++) l = l << 8 | x[i]; }
                    uint8_t mk[4]; if (!in(mk, 4)) return 0; cur->resize(l); *off = 0; if (l && !in(cur->data(), l)) return 0;
                    for (size_t i = 0; i < l; i++) (*cur)[i] ^= mk[i & 3];
                    if (op == 8) return 0;
                }
                size_t k = std::min(n, cur->size() - *off); memcpy(d, cur->data() + *off, k); *off += k; return (long)k;
            };
            In win = [wsome](uint8_t* d, size_t n) { while (n) { long r = wsome(d, n); if (r <= 0) return false; d += r; n -= r; } return true; };
            Out wout = [c](const uint8_t* d, size_t n) { Bytes f{0x82}; if (n < 126) f.push_back((uint8_t)n); else if (n < 65536) f.insert(f.end(), {126, (uint8_t)(n >> 8), (uint8_t)n}); else { f.push_back(127); for (int i = 7; i >= 0; i--) f.push_back((uint8_t)((uint64_t)n >> (8 * i))); } f.insert(f.end(), d, d + n); return sendAll(c, f.data(), f.size()); };
            if (path == "/v") {
                pollfd q{c, POLLIN, 0}; if (poll(&q, 1, 4000) == 0) { late++; return; }
                if (ws) vless(win, wsome, wout); else vless(in, some, out);
            } else ajkSrv(ws ? win : in, ws ? wout : out);
            return;
        }
    }
    // TCP target: echoes; a "HEAD / GET" request gets a web answer. UDP: echoes; port 53 gets a DNS answer 9.9.9.9 (TTL 60).
    Bytes dns(const Bytes& q) { dnsAsked++; size_t e = 12; while (e < q.size() && q[e]) e += q[e] + 1; e += 5; Bytes r(q.begin(), q.begin() + std::min(e, q.size())); r[2] = 0x81; r[3] = 0x80; r[7] = 1; r[8] = r[9] = r[10] = r[11] = 0; const uint8_t a[] = {0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 9, 9, 9, 9}; r.insert(r.end(), a, a + 16); return r; }
    Bytes tcpAnswer(const uint8_t* d, size_t n) {
        std::string s((const char*)d, n);
        if (s.rfind("HEAD ", 0) == 0) { if (webDelay) sleepMs(webDelay); std::string r = "HTTP/1.1 204 No Content\r\n\r\n"; return Bytes(r.begin(), r.end()); }
        return Bytes(d, d + n);
    }
    void vless(const In& in, const Some& some, const Out& out) {
        uint8_t h[22]; if (!in(h, 22)) return; int cmd = h[18], port = h[19] << 8 | h[20]; size_t n = 4; uint8_t l; if (h[21] == 2) { if (!in(&l, 1)) return; n = l; } Bytes a(n); if (!in(a.data(), n)) return;
        (cmd == 2 ? udpFlows : tcpFlows)++;
        if (mode == 1) return;
        const uint8_t ok[2] = {0, 0}; bool first = true; uint8_t b[16384];
        if (cmd == 2) for (;;) { uint8_t x[2]; if (!in(x, 2)) return; size_t k = x[0] << 8 | x[1]; Bytes d(k); if (!in(d.data(), k)) return; if (mode == 2) continue; if (port == 53) d = dns(d); Bytes o; if (first) o.insert(o.end(), ok, ok + 2); first = false; o.push_back(d.size() >> 8); o.push_back((uint8_t)d.size()); o.insert(o.end(), d.begin(), d.end()); if (!out(o.data(), o.size())) return; }
        for (;;) { long r = some(b, sizeof b); if (r <= 0) return; if (mode == 2) continue; Bytes d = tcpAnswer(b, (size_t)r), o; if (first) o.insert(o.end(), ok, ok + 2); first = false; o.insert(o.end(), d.begin(), d.end()); if (!out(o.data(), o.size())) return; }
    }
    void ajkSrv(const In& in, const Out& out) {
        uint8_t hello[40]; if (!in(hello, 40)) return;
        const std::string sec = "test-secret"; Bytes key(sec.begin(), sec.end()), nonce(hello, hello + 16);
        ajk::ChaCha20Poly1305 rx(ajk::hkdf32(key, nonce, "AJK c2s")), tx(ajk::hkdf32(key, nonce, "AJK s2c")); uint64_t rn = 0, tn = 0;
        auto recvF = [&](Bytes& o) { uint8_t h[18]; Bytes l; if (!in(h, 18) || !rx.open(rn++, h, 18, l)) return false; size_t n = l[0] << 8 | l[1]; if (!n) { o.clear(); return false; } Bytes b(n + 16); return in(b.data(), b.size()) && rx.open(rn++, b.data(), b.size(), o); };
        auto sendF = [&](const uint8_t* d, size_t n) { uint8_t h[2] = {(uint8_t)(n >> 8), (uint8_t)n}; Bytes a = tx.seal(tn++, h, 2), b = tx.seal(tn++, d, n); a.insert(a.end(), b.begin(), b.end()); return out(a.data(), a.size()); };
        Bytes c; if (!recvF(c) || c.size() < 5) return;
        size_t o = c[2] == 1 ? 7 : c[2] == 3 ? 4 + c[3] : 19; int port = c[o] << 8 | c[o + 1];
        if (c[1] > 2) return;                                       // no mux: an older server
        (c[1] == 2 ? udpFlows : tcpFlows)++;
        const uint8_t ok = 0; if (!sendF(&ok, 1)) return;
        Bytes d; while (recvF(d)) { if (mode == 2) continue; if (c[1] == 2) { if (port == 53) d = dns(d); } else d = tcpAnswer(d.data(), d.size()); if (!sendF(d.data(), d.size())) return; }
    }
};

inline int socksOpen(int port, int cmd, int dport, sockaddr_in* relay = nullptr) {
    int s = dial(port); if (s < 0) return -1;
    uint8_t req[13] = {5, 1, 0, 5, (uint8_t)cmd, 0, 1, 1, 2, 3, 4, (uint8_t)(dport >> 8), (uint8_t)dport}, r[12];
    sendAll(s, req, 13); timeval tv{10, 0}; setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    if (recv(s, r, 12, MSG_WAITALL) != 12 || r[3] != 0) { close(s); return -1; }
    if (relay) { memset(relay, 0, sizeof *relay); relay->sin_family = AF_INET; relay->sin_addr.s_addr = htonl(0x7f000001); relay->sin_port = htons(r[10] << 8 | r[11]); }
    return s;
}
// ms from "app opens a connection" to the first byte of the answer
inline double firstByte(int port) {
    auto t0 = Clock::now(); int s = socksOpen(port, 1, 80); if (s < 0) return -1;
    char b[8]; sendAll(s, "hello", 5); ssize_t n = recv(s, b, 5, MSG_WAITALL); double ms = msSince(t0); close(s);
    return n == 5 && !memcmp(b, "hello", 5) ? ms : -1;
}
struct Game { int sent = 0, answered = 0; double mean = 0, p95 = 0, worst = 0, gap = 0; };
// at(i) runs before packet i; the first second (connecting) is not counted
inline Game play(int port, int packets, std::function<void(int)> at = nullptr) {
    Game g; sockaddr_in to; int t = socksOpen(port, 3, 0, &to); if (t < 0) return g;
    int u = socket(AF_INET, SOCK_DGRAM, 0); connect(u, (sockaddr*)&to, sizeof to); timeval tv{0, 700000}; setsockopt(u, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    std::vector<Clock::time_point> when(packets); std::vector<double> rtt; std::mutex m; std::atomic<bool> done{false}; Clock::time_point last; double gap = 0;
    std::thread rx([&] { uint8_t b[256]; for (;;) { ssize_t n = recv(u, b, sizeof b, 0); if (n < 14) { if (done) return; continue; } int i; memcpy(&i, b + 10, 4); std::lock_guard<std::mutex> l(m); if (i < 60 || i >= packets) continue; rtt.push_back(msSince(when[i])); if (last.time_since_epoch().count()) gap = std::max(gap, msSince(last)); last = Clock::now(); } });
    for (int i = 0; i < packets; i++) { if (at) at(i); uint8_t p[74] = {0, 0, 0, 1, 5, 6, 7, 8, 5000 >> 8, 5000 & 255}; memcpy(p + 10, &i, 4); { std::lock_guard<std::mutex> l(m); when[i] = Clock::now(); } send(u, p, sizeof p, 0); sleepMs(16); }
    sleepMs(400); done = true; rx.join(); close(u); close(t);
    g.sent = packets - 60; g.answered = (int)rtt.size(); g.gap = gap;
    if (!rtt.empty()) { std::sort(rtt.begin(), rtt.end()); for (double r : rtt) g.mean += r; g.mean /= rtt.size(); g.p95 = rtt[std::min(rtt.size() - 1, rtt.size() * 95 / 100)]; g.worst = rtt.back(); }
    return g;
}
