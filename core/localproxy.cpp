#include "localproxy.h"
#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <map>
#include <vector>

namespace ajk {

std::atomic<int> LocalProxy::lingerMs{30000};

bool LocalProxy::start(std::shared_ptr<Client> client, int port, std::string& err) {
    stop();
    { std::lock_guard<std::mutex> g(clientMu_); client_ = std::move(client); }
    if (!lis_.listen("127.0.0.1", port, err)) return false;
    running_ = true;
    std::weak_ptr<LocalProxy> weak = weak_from_this();
    if (!weak.expired()) dns_ = DnsProxy::make([weak]() -> std::shared_ptr<Client> { auto p = weak.lock(); return p ? p->client() : nullptr; });
    const bool owned = !weak.expired();            // false only for a proxy on the stack (tests/ajk_cli)
    acceptor_ = std::thread([this, weak, owned] {
        while (running_) {
            SockPtr c = lis_.accept();
            if (!c) break;
            std::shared_ptr<LocalProxy> self = owned ? weak.lock() : nullptr;
            if ((owned && !self) || !running_) { c->close(); break; }
            try { std::thread([this, self, c] { serve(c); }).detach(); } catch (...) { c->close(); }   // self keeps the proxy alive for this connection
        }
    });
    return true;
}

void LocalProxy::serve(SockPtr c) {
    netThread();
    { std::lock_guard<std::mutex> g(liveMu_); if (!running_) { c->close(); return; } socks_.insert(c); }
    try { handle(c); } catch (...) { c->close(); }
    std::lock_guard<std::mutex> g(liveMu_); socks_.erase(c);
}

void LocalProxy::stop() {
    if (!running_ && !acceptor_.joinable()) return;
    running_ = false;
    lis_.close();
    if (acceptor_.joinable()) {
        if (acceptor_.get_id() == std::this_thread::get_id()) acceptor_.detach();   // last reference dropped by the acceptor
        else acceptor_.join();
    }
    std::set<TunnelPtr> ts; std::set<SockPtr> cs;
    { std::lock_guard<std::mutex> g(liveMu_); ts = live_; cs = socks_; }
    if (dns_) dns_->stop();
    for (auto& t : ts) std::thread([t] { t->close(); }).detach();      // all at once (an XHTTP one may wait 3 s to flush); blocked relays wake up
    for (auto& c : cs) c->close();
}

void LocalProxy::resetFlows() { auto c = client(); if (!c || !c->survives()) reopen(false); }
void LocalProxy::reopen(bool otherServer) {
    epoch_++;
    std::set<TunnelPtr> all;
    { std::lock_guard<std::mutex> g(liveMu_); all = live_; }
    for (auto& t : all) std::thread([t] { t->close(); }).detach();     // all at once, not one after the other
    if (dns_) dns_->reset(otherServer);
}

TunnelPtr LocalProxy::openNow(bool udp, const std::string& host, int port, const std::function<bool()>& stop) {
    struct S { std::mutex m; std::condition_variable cv; bool done = false, left = false; TunnelPtr t; std::exception_ptr e; };
    requests_++;
    while (true) {
        const unsigned epoch = epoch_;
        auto c = client();
        if (!c || !running_) throw IoError("stopped");
        auto s = std::make_shared<S>();
        std::thread([s, c, udp, host, port] {
            TunnelPtr t; std::exception_ptr e;
            try { t = udp ? c->openUdp(host, port) : c->openTcp(host, port); } catch (...) { e = std::current_exception(); }
            { std::lock_guard<std::mutex> l(s->m); if (!s->left) { s->t = t; s->e = e; s->done = true; t.reset(); } }
            s->cv.notify_all();
            if (t) t->close();                         // nobody waits for it any more
        }).detach();
        std::unique_lock<std::mutex> l(s->m);
        while (!s->done && epoch == epoch_ && running_ && !(stop && stop())) s->cv.wait_for(l, std::chrono::milliseconds(100));
        if (s->done) { if (s->e) std::rethrow_exception(s->e); return s->t; }
        s->left = true;
        if (!running_ || (stop && stop())) throw IoError("stopped");
    }
}

void LocalProxy::setClient(std::shared_ptr<Client> c) {
    { std::lock_guard<std::mutex> g(clientMu_); client_.swap(c); }
    reopen(true);
    if (c) c->enablePool(false);                   // the old server's ready connections
}

void LocalProxy::relay(SockPtr c, TunnelPtr t) {
    active_++;
    { std::lock_guard<std::mutex> g(liveMu_); live_.insert(t); }
    struct End { std::mutex m; std::condition_variable cv; bool over = false; std::atomic<int64_t> last{0}; } end;    // last: something came down
    auto ms = [] { return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count(); };
    end.last = ms();
    std::thread upThread([this, c, t, &end, &ms] {
        netThread();
        uint8_t buf[16384];
        try {
            while (true) {
                long n = c->read(buf, sizeof buf);
                if (n <= 0) break;
                t->send(buf, (size_t)n); up_ += (uint64_t)n;
            }
            t->sendEof();
            // The app has hung up. V2RAY has no way to tell the server, and a dead path never answers: such connections stayed for good.
            std::unique_lock<std::mutex> l(end.m);
            while (!end.over && ms() - end.last < lingerMs) end.cv.wait_for(l, std::chrono::milliseconds(std::min(1000, lingerMs / 4 + 1)));
            if (!end.over) t->close();
        } catch (...) { t->close(); }
    });
    try {
        Bytes data;
        while (t->recv(data)) {
            if (!c->writeAll(data.data(), data.size())) break;
            down_ += data.size(); end.last = ms();
        }
        c->shutdownWrite();
    } catch (...) {}
    // the browser closes its side once it has what it needs; give the uplink a moment, then tear down
    c->close(); t->close();
    { std::lock_guard<std::mutex> l(end.m); end.over = true; }
    end.cv.notify_all();
    upThread.join();
    { std::lock_guard<std::mutex> g(liveMu_); live_.erase(t); }
    active_--;
}

static bool readN(ISock& s, uint8_t* b, size_t n) { return s.readFully(b, n); }

namespace {
int64_t nowMs() { return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count(); }
const int64_t STALE_MS = 400;        // a game's packet that waited longer is dropped: a burst of old positions only makes new ones late
const int TRIES = 3;
// One UDP destination of an app. Its packets wait in its own queue, so a flow whose tunnel is slow, stuck or still connecting never
// holds up the others.
struct Flow {
    struct Item { Bytes d; int64_t at; };
    std::mutex m; std::condition_variable cv; TunnelPtr t; std::deque<Item> q;
    std::atomic<bool> dead{false}, done{false}; std::thread th;
    std::atomic<int64_t> last{nowMs()}, sent{nowMs()};          // last packet either way / from the app (idle flows are closed)
    void push(Bytes&& d) {                                      // full queue: the oldest goes
        const int64_t now = nowMs();
        { std::lock_guard<std::mutex> g(m); if (q.size() >= 256) q.pop_front(); q.push_back({std::move(d), now}); }
        last = now; sent = now; cv.notify_all();
    }
    void end() { TunnelPtr x; { std::lock_guard<std::mutex> g(m); dead = true; x = t; } cv.notify_all(); if (x) std::thread([x] { x->close(); }).detach(); }   // returns at once
    void kill() { end(); if (th.joinable()) th.join(); }
    // a pause that ends when the flow does
    bool rest(int ms) { std::unique_lock<std::mutex> g(m); return !cv.wait_for(g, std::chrono::milliseconds(ms), [&] { return dead.load(); }); }
};
}

// Opens the flow's tunnel, carries packets, and opens a new one when it breaks in the middle of a game. Before, one failed attempt
// ended the flow and every following packet of the game started another attempt.
void LocalProxy::flowLoop(const UdpSink& back, void* flow, const std::string& host, int dport) {
    netThread();
    Flow* f = (Flow*)flow;
    const bool game = dport != 53;
    std::shared_ptr<Client> counted;
    if (game && (counted = client())) counted->gameFlow(1);
    int wait = 0;
    for (int fails = 0; fails < TRIES && !f->dead && running_;) {
        if (wait && !f->rest(wait)) break;
        TunnelPtr t;
        try { t = openNow(true, host, dport, [f] { return f->dead.load(); }); }
        catch (const std::exception& e) { fails++; wait = 300 * fails; if (fails == TRIES && !f->dead && onError) onError(e.what()); continue; }
        { std::lock_guard<std::mutex> g(f->m); if (!f->dead) f->t = t; }
        { std::lock_guard<std::mutex> g(liveMu_); live_.insert(t); }                            // a network change resets UDP flows too
        if (game) t->lowLatency();
        const int64_t ready = nowMs();                                                          // waiting for the tunnel to open does not make a packet old
        std::atomic<bool> over{false}, got{false};
        std::thread tx([&] {
            netThread();
            try {
                while (true) {
                    Flow::Item it;
                    {
                        std::unique_lock<std::mutex> g(f->m);
                        f->cv.wait(g, [&] { return f->dead || over || !f->q.empty(); });
                        if (f->dead || over) break;
                        it = std::move(f->q.front()); f->q.pop_front();
                    }
                    if (game && nowMs() - std::max(it.at, ready) > STALE_MS) continue;
                    t->send(it.d.data(), it.d.size()); up_ += it.d.size();
                }
            } catch (...) {}
            t->close();                                                                         // wakes the receive loop below
        });
        try {
            Bytes in;
            while (!f->dead && t->recv(in)) {
                got = true;
                back(in.data(), in.size()); down_ += in.size();
                f->last = nowMs();
            }
        } catch (...) {}
        { std::lock_guard<std::mutex> g(f->m); over = true; f->t.reset(); }
        f->cv.notify_all();
        t->close(); tx.join();
        { std::lock_guard<std::mutex> g(liveMu_); live_.erase(t); }
        const int64_t lived = nowMs() - ready;
        if (lived > 5000 || (got && lived > 1000)) { fails = 0; wait = 0; }                      // it worked: a new one now
        else { fails++; wait = 20 * fails * fails; if (auto c = client()) c->dropReady(); }      // a ready connection that broke together with the last one: the others are no better
        if (!game || nowMs() - f->sent > 3000) break;                                           // quiet: the next packet opens a new flow
    }
    if (counted) counted->gameFlow(-1);
    f->end();
    f->done = true;
}

UdpFlows::~UdpFlows() {
    std::vector<std::shared_ptr<void>> all;
    { std::lock_guard<std::mutex> g(m_); for (auto& f : flows_) all.push_back(f.second); all.insert(all.end(), ended_.begin(), ended_.end()); flows_.clear(); ended_.clear(); }
    for (auto& f : all) ((Flow*)f.get())->end();
    for (auto& f : all) ((Flow*)f.get())->kill();
}
void UdpFlows::sweep() {
    std::lock_guard<std::mutex> g(m_);
    const int64_t now = nowMs();
    for (auto it = flows_.begin(); it != flows_.end();) {
        Flow* f = (Flow*)it->second.get();
        if (f->dead || now - f->last > 180000) { f->end(); ended_.push_back(it->second); it = flows_.erase(it); } else ++it;       // a game keeps its flow busy; a closed page does not
    }
    for (size_t i = 0; i < ended_.size();) {
        Flow* f = (Flow*)ended_[i].get();
        if (f->done) { f->th.join(); ended_[i] = ended_.back(); ended_.pop_back(); } else i++;
    }
}
void UdpFlows::packet(const Bytes& key, const std::string& host, int dport, Bytes&& d, const LocalProxy::UdpSink& back) {
    if (d.empty() || d.size() > 16384) return;
    if (dport == 53 && p_.dns_) {                                  // a lookup: the shared DNS tunnel and cache
        p_.dns_->query(d, [back](const Bytes& r) { back(r.data(), r.size()); });
        return;
    }
    if (!p_.running_ || dport == 443 || (dport != 53 && !p_.udpOn_)) return;      // QUIC: browsers use TCP. UDP switched off: games / calls dropped, DNS always goes through
    std::lock_guard<std::mutex> g(m_);
    auto it = flows_.find(key);
    if (it != flows_.end()) {
        Flow* f = (Flow*)it->second.get();
        if (!f->dead) { f->push(std::move(d)); return; }
        ended_.push_back(it->second); flows_.erase(it);
    }
    if (ended_.size() >= 512) return;
    if (flows_.size() >= 256) {                                    // the longest unused one goes (peer to peer apps open hundreds)
        auto old = flows_.begin();
        for (auto i = flows_.begin(); i != flows_.end(); ++i) if (((Flow*)i->second.get())->last < ((Flow*)old->second.get())->last) old = i;
        ((Flow*)old->second.get())->end(); ended_.push_back(old->second); flows_.erase(old);
    }
    auto f = std::make_shared<Flow>();
    f->push(std::move(d));
    LocalProxy* p = &p_; Flow* raw = f.get();
    f->th = std::thread([p, raw, back, host, dport] { p->flowLoop(back, raw, host, dport); });
    flows_[key] = f;
}

void LocalProxy::serveApp(SockPtr c, const std::string& host, int port) {
    netThread();
    { std::lock_guard<std::mutex> g(liveMu_); if (!running_) { c->close(); return; } socks_.insert(c); }
    try { relay(c, openNow(false, host, port)); }
    catch (const std::exception& e) { c->close(); if (onError && running_) onError(e.what()); }
    std::lock_guard<std::mutex> g(liveMu_); socks_.erase(c);
}

void LocalProxy::udpAssociate(SockPtr c) {
    int port = 0;
    UdpPtr u = UdpSock::bindLocal(port);
    if (!u) { c->close(); return; }
    const uint8_t ok[10] = {5, 0, 0, 1, 127, 0, 0, 1, (uint8_t)(port >> 8), (uint8_t)port};
    c->writeAll(ok, 10);
    c->setReadTimeout(0);
    active_++;
    std::thread pump([this, u] {
        UdpFlows flows(*this);
        Bytes buf(65536);
        long n;
        int64_t sweep = nowMs();
        while (running_ && (n = u->recv(buf.data(), buf.size(), 500)) >= 0) {
            if (nowMs() - sweep > 5000) { sweep = nowMs(); flows.sweep(); }
            if (n < 10 || buf[2] != 0) continue;               // or a recv timeout tick
            size_t alen = buf[3] == 1 ? 4 : buf[3] == 4 ? 16 : buf[3] == 3 ? 1 + (size_t)buf[4] : 0;
            size_t off = 4 + alen + 2;
            if (!alen || (size_t)n <= off) continue;
            const int dport = buf[off - 2] << 8 | buf[off - 1];
            std::string host;
            if (buf[3] == 3) host.assign(buf.begin() + 5, buf.begin() + 4 + (long)alen);
            else if (buf[3] == 1) host = std::to_string(buf[4]) + "." + std::to_string(buf[5]) + "." + std::to_string(buf[6]) + "." + std::to_string(buf[7]);
            else continue;                                     // IPv6 is not tunnelled
            const Bytes key(buf.begin(), buf.begin() + (long)off);
            flows.packet(key, host, dport, Bytes(buf.begin() + (long)off, buf.begin() + n), [u, key](const uint8_t* d, size_t k) { Bytes out(key); out.insert(out.end(), d, d + k); u->send(out.data(), out.size()); });
        }
    });
    uint8_t b;
    while (c->read(&b, 1) > 0) {}                              // association lives as long as this TCP connection
    u->close(); c->close();
    pump.join();
    active_--;
}

void LocalProxy::handle(SockPtr c) {
    try {
        c->setReadTimeout(30000);
        uint8_t first;
        if (c->read(&first, 1) != 1) { c->close(); return; }
        std::string host; int port = 0; std::string pending;   // pending = bytes to send into the tunnel first
        bool socks = first == 0x05, connectMethod = false;
        if (socks) {
            uint8_t nm; if (!readN(*c, &nm, 1)) { c->close(); return; }
            Bytes methods(nm); if (nm && !readN(*c, methods.data(), nm)) { c->close(); return; }
            const uint8_t ok[2] = {5, 0}; c->writeAll(ok, 2);
            uint8_t h[4]; if (!readN(*c, h, 4)) { c->close(); return; }
            if (h[1] != 1 && h[1] != 3) { const uint8_t r[10] = {5, 7, 0, 1, 0, 0, 0, 0, 0, 0}; c->writeAll(r, 10); c->close(); return; }
            if (h[3] == 1) { uint8_t a[4]; if (!readN(*c, a, 4)) { c->close(); return; } char b[32]; snprintf(b, sizeof b, "%d.%d.%d.%d", a[0], a[1], a[2], a[3]); host = b; }
            else if (h[3] == 3) { uint8_t l; if (!readN(*c, &l, 1)) { c->close(); return; } Bytes d(l); if (l && !readN(*c, d.data(), l)) { c->close(); return; } host.assign(d.begin(), d.end()); }
            else if (h[3] == 4) { uint8_t a[16]; if (!readN(*c, a, 16)) { c->close(); return; }
                char b[64]; b[0] = 0; std::string s; for (int i = 0; i < 16; i += 2) { snprintf(b, sizeof b, "%x", a[i] << 8 | a[i + 1]); s += b; if (i < 14) s += ":"; } host = s; }
            else { c->close(); return; }
            uint8_t p[2]; if (!readN(*c, p, 2)) { c->close(); return; }
            port = p[0] << 8 | p[1];
            if (h[1] == 3) { udpAssociate(c); return; }
        } else {
            std::string head(1, (char)first);
            uint8_t b;
            while (head.size() < 16384) {
                if (c->read(&b, 1) != 1) { c->close(); return; }
                head += (char)b;
                size_t n = head.size();
                if (n >= 4 && head.compare(n - 4, 4, "\r\n\r\n") == 0) break;
            }
            size_t sp1 = head.find(' '), sp2 = head.find(' ', sp1 + 1), eol = head.find("\r\n");
            if (sp1 == std::string::npos || sp2 == std::string::npos) { c->close(); return; }
            std::string method = head.substr(0, sp1), target = head.substr(sp1 + 1, sp2 - sp1 - 1), rest = head.substr(sp2, eol - sp2);
            std::string hp;
            if (method == "CONNECT") { connectMethod = true; hp = target; }
            else {
                size_t se = target.find("://");
                if (se == std::string::npos) { const char* r = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"; c->writeAll((const uint8_t*)r, strlen(r)); c->close(); return; }
                size_t ps = target.find('/', se + 3);
                hp = target.substr(se + 3, (ps == std::string::npos ? target.size() : ps) - se - 3);
                std::string path = ps == std::string::npos ? "/" : target.substr(ps);
                std::string tail = head.substr(eol);
                // force one request per connection (the target may differ next time)
                std::string lowTail = tail; for (auto& ch : lowTail) ch = (char)tolower((unsigned char)ch);
                size_t pc = lowTail.find("\r\nproxy-connection:");
                if (pc != std::string::npos) { size_t e = tail.find("\r\n", pc + 2); tail.erase(pc, e - pc); lowTail = tail; for (auto& ch : lowTail) ch = (char)tolower((unsigned char)ch); }
                size_t cn = lowTail.find("\r\nconnection:");
                if (cn != std::string::npos) { size_t e = tail.find("\r\n", cn + 2); tail.erase(cn, e - cn); }
                tail.insert(tail.size() - 4, "\r\nConnection: close");
                pending = method + " " + path + rest + tail;
            }
            size_t colon = hp.rfind(':');
            if (!hp.empty() && hp[0] == '[') { size_t e = hp.find(']'); host = hp.substr(1, e - 1); port = (e + 1 < hp.size() && hp[e + 1] == ':') ? atoi(hp.c_str() + e + 2) : 80; }
            else if (colon != std::string::npos) { host = hp.substr(0, colon); port = atoi(hp.c_str() + colon + 1); }
            else { host = hp; port = connectMethod ? 443 : 80; }
        }
        if (host.empty() || port <= 0) { c->close(); return; }
        c->setReadTimeout(0);

        TunnelPtr t;
        try {
            // answered as soon as the request is on its way: waiting for the server's "connected" cost every connection one round trip
            t = openNow(false, host, port);
        } catch (const std::exception& e) {
            if (socks) { const uint8_t r[10] = {5, 5, 0, 1, 0, 0, 0, 0, 0, 0}; c->writeAll(r, 10); }
            else { const char* r = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"; c->writeAll((const uint8_t*)r, strlen(r)); }
            if (onError) onError(std::string(e.what()));
            if (t) t->close();
            c->close(); return;
        }
        if (socks) { const uint8_t r[10] = {5, 0, 0, 1, 0, 0, 0, 0, 0, 0}; c->writeAll(r, 10); }
        else if (connectMethod) { const char* r = "HTTP/1.1 200 Connection Established\r\n\r\n"; c->writeAll((const uint8_t*)r, strlen(r)); }
        else { t->send((const uint8_t*)pending.data(), pending.size()); up_ += pending.size(); }
        relay(c, t);
    } catch (const std::exception& e) {
        if (onError) onError(e.what());
        c->close();
    }
}

}  // namespace ajk
