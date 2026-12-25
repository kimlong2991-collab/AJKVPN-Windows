#include "smart.h"
#include "ajk.h"
#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <thread>

namespace ajk {
namespace {
using Clock = std::chrono::steady_clock;
long since(Clock::time_point t) { return (long)std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t).count(); }
const int PARALLEL = 12;
const long GRACE = 1500, LIMIT = 45000;        // after the first working server the others get GRACE to beat it

long once(Tunnel& t, const std::string& req) {
    auto t0 = Clock::now();
    t.send((const uint8_t*)req.data(), req.size());
    std::string head; Bytes d;
    while (head.find("\r\n\r\n") == std::string::npos) {
        if (!t.recv(d)) return -1;
        head.append((const char*)d.data(), d.size());
        if (head.compare(0, std::min<size_t>(5, head.size()), "HTTP/", 0, std::min<size_t>(5, head.size())) != 0 || head.size() > 65536) return -1;
    }
    return std::max(1L, since(t0));
}

// The time limit holds for all of it: a dead address alone can keep a connect waiting much longer.
long ask(const Profile& p, const char* host, const char* path, int limitMs, bool twice = true, std::string* why = nullptr) {
    struct S { std::mutex m; std::condition_variable cv; bool done = false, over = false; long ms = -1; TunnelPtr t; std::string why; };
    auto s = std::make_shared<S>();
    const std::string req = std::string("HEAD ") + path + " HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: Mozilla/5.0\r\nConnection: keep-alive\r\n\r\n", h = host;
    std::thread([s, p, req, h, twice] {
        long ms = -1; TunnelPtr t; std::string why = "Server closed the connection (wrong secret, path, or PC clock?)";
        try {
            Client c(p);
            t = c.openTcp(h, 80);
            bool go; { std::lock_guard<std::mutex> l(s->m); go = !s->over; if (go) s->t = t; }
            if (go) {
                ms = once(*t, req);                                 // includes the server's own connect
                if (ms > 0 && twice) { long again = -1; try { again = once(*t, req); } catch (...) {} if (again > 0) ms = std::min(ms, again); }   // the clean round trip
            }
        } catch (const std::exception& e) { const std::string x = e.what(); if (x != "connection closed" && x != "closed") why = x; } catch (...) {}
        { std::lock_guard<std::mutex> l(s->m); s->why = why; s->ms = ms; s->done = true; s->t.reset(); }
        s->cv.notify_all();
        if (t) t->close();
    }).detach();
    TunnelPtr t; long ms;
    { std::unique_lock<std::mutex> l(s->m); s->cv.wait_for(l, std::chrono::milliseconds(limitMs), [&] { return s->done; }); s->over = true; ms = s->done ? s->ms : -1; t = s->t; if (why) *why = ms > 0 ? "" : s->done ? s->why : "Server did not answer in time"; }
    if (t) std::thread([t] { t->close(); }).detach();
    return ms;
}
}  // namespace

std::vector<std::string> dialHosts(const Profile& p) {
    std::vector<std::string> hosts{p.address};
    if (p.hasProxy() && !p.proxyHost().empty()) hosts.push_back(p.proxyHost());
    if (p.isDnsLike()) { std::string dh; int dp = 0; if (p.dnsTarget(dh, dp) && dh != p.address) hosts.push_back(dh); }
    if (p.isVayDns()) { std::string vh = p.vayTargetHost(); if (!vh.empty() && vh != p.address) hosts.push_back(vh); }   // VDNS resolver (UDP / DoT / DoH host)
    return hosts;
}

long smartMeasure(const Profile& p) {
    const bool slow = p.isDnsLike() || p.isVayDns();
    long ms = ask(p, "1.1.1.1", "/", slow ? 10000 : 4500);
    return ms > 0 ? ms : ask(p, "www.google.com", "/generate_204", slow ? 8000 : 3500);        // some servers cannot reach 1.1.1.1
}

std::string serverTrouble(const Profile& p, int limitMs) {
    struct S { std::mutex m; std::condition_variable cv; int left = 1; bool ok = false; std::string why; };
    auto s = std::make_shared<S>();
    const bool slow = p.isDnsLike() || p.isVayDns();
    if (slow) limitMs *= 2;
    auto go = [&](const char* host, const char* path) {
        std::thread([s, p, host, path, limitMs] {
            std::string why; try { ask(p, host, path, limitMs, false, &why); } catch (const std::exception& e) { why = e.what(); }
            { std::lock_guard<std::mutex> l(s->m); s->left--; if (why.empty()) s->ok = true; else if (s->why.empty()) s->why = why; }
            s->cv.notify_all();
        }).detach();
    };
    go("1.1.1.1", "/");
    std::unique_lock<std::mutex> l(s->m);
    s->cv.wait_for(l, std::chrono::milliseconds(slow ? 4000 : 1200), [&] { return s->left == 0; });
    if (s->ok) return "";
    s->left++; l.unlock(); go("www.google.com", "/generate_204"); l.lock();
    s->cv.wait(l, [&] { return s->ok || s->left == 0; });                 // every question has its own time limit
    return s->ok ? "" : s->why;
}

int smartBest(const std::vector<SmartItem>& items, const std::function<bool()>& stopped, const std::function<long(const Profile&)>& measure) {
    struct S { std::mutex m; std::condition_variable cv; std::vector<std::pair<int, long>> out; std::vector<int> order; size_t next = 0; bool over = false; std::vector<SmartItem> items; std::function<long(const Profile&)> f; };
    auto s = std::make_shared<S>();
    s->items = items; s->f = measure;
    auto isSlow = [&](int i) { return items[(size_t)i].p.isDnsLike() || items[(size_t)i].p.isVayDns(); };
    for (int pass = 0; pass < 2; pass++) for (int i = 0; i < (int)items.size(); i++) if (isSlow(i) == (pass == 1)) s->order.push_back(i);
    for (int w = 0; w < std::min<int>(PARALLEL, (int)items.size()); w++)
        std::thread([s] {
            while (true) {
                int i; { std::lock_guard<std::mutex> l(s->m); if (s->over || s->next >= s->order.size()) return; i = s->order[s->next++]; }
                const long ms = s->f(s->items[(size_t)i].p);
                { std::lock_guard<std::mutex> l(s->m); s->out.push_back({i, ms}); }
                s->cv.notify_all();
            }
        }).detach();
    const auto t0 = Clock::now(); long until = LIMIT; int fast = -1, slow = -1; long fastMs = 0, slowMs = 0; size_t seen = 0;
    std::unique_lock<std::mutex> l(s->m);
    while (seen < items.size() && since(t0) < until && !stopped()) {
        if (seen == s->out.size()) { s->cv.wait_for(l, std::chrono::milliseconds(100)); continue; }
        const auto r = s->out[seen++];
        if (r.second <= 0) continue;
        if (isSlow(r.first)) { if (slow < 0 || r.second < slowMs) { slow = r.first; slowMs = r.second; } }
        else { if (fast < 0) until = std::min(until, since(t0) + GRACE); if (fast < 0 || r.second < fastMs) { fast = r.first; fastMs = r.second; } }
    }
    s->over = true;
    return stopped() ? -1 : fast >= 0 ? fast : slow;
}

}  // namespace ajk
