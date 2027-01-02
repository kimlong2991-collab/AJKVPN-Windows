#include "net.h"
#include "crypto.h"
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <cstring>
#include <algorithm>
#include <functional>
#include <map>
#include <set>
#include <thread>

#if defined(_WIN32)
  #define WIN32_LEAN_AND_MEAN
  #define NOMINMAX
  #include <winsock2.h>
  #include <ws2tcpip.h>
  #include <windows.h>
  #include <mstcpip.h>
  #pragma comment(lib, "ws2_32.lib")
  #ifndef IP_UNICAST_IF
  #define IP_UNICAST_IF 31
  #endif
  #ifndef TCP_MAXRT
  #define TCP_MAXRT 5
  #endif
  typedef SOCKET sock_t;
  #define BADSOCK INVALID_SOCKET
  static inline void closeSock(sock_t s) { closesocket(s); }
  static inline int pollFd(sock_t s, short ev, int ms) { WSAPOLLFD p; p.fd = s; p.events = ev; p.revents = 0; int r = WSAPoll(&p, 1, ms); return r > 0 ? p.revents : r; }
  static inline void setNonBlock(sock_t s, bool nb) { u_long m = nb ? 1 : 0; ioctlsocket(s, FIONBIO, &m); }
  static inline int lastErr() { return WSAGetLastError(); }
  #define WOULDBLOCK(e) ((e) == WSAEWOULDBLOCK || (e) == WSAEINPROGRESS)
  #define POLLIN_ POLLRDNORM
  #define POLLOUT_ POLLWRNORM
  static struct WsaInit { WsaInit() { WSADATA d; WSAStartup(MAKEWORD(2, 2), &d); } } wsaInit;
  #define SEND_FLAGS 0
#else
  #include <arpa/inet.h>
  #include <errno.h>
  #include <fcntl.h>
  #include <netdb.h>
  #include <netinet/in.h>
  #include <netinet/tcp.h>
  #include <poll.h>
  #include <signal.h>
  #include <sys/socket.h>
  #include <unistd.h>
  typedef int sock_t;
  #define BADSOCK (-1)
  static inline void closeSock(sock_t s) { ::close(s); }
  static inline int pollFd(sock_t s, short ev, int ms) { pollfd p{s, ev, 0}; int r = ::poll(&p, 1, ms); return r > 0 ? p.revents : r; }
  static inline void setNonBlock(sock_t s, bool nb) { int f = fcntl(s, F_GETFL, 0); fcntl(s, F_SETFL, nb ? (f | O_NONBLOCK) : (f & ~O_NONBLOCK)); }
  static inline int lastErr() { return errno; }
  #define WOULDBLOCK(e) ((e) == EWOULDBLOCK || (e) == EAGAIN || (e) == EINPROGRESS || (e) == EINTR)
  #define POLLIN_ POLLIN
  #define POLLOUT_ POLLOUT
  #define SEND_FLAGS MSG_NOSIGNAL
#endif

namespace ajk {

// Windows' own limits are minutes to hours: a connection on a dead path (Wi-Fi off and on, a sleeping laptop, a NAT that forgot
// it) hung for that long. Unanswered data gives up after `sec`, an idle connection is checked after 30 s of silence.
static void setDropTime(sock_t s, int sec) {
#if defined(_WIN32)
    DWORD v = (DWORD)sec;
    setsockopt(s, IPPROTO_TCP, TCP_MAXRT, (const char*)&v, sizeof v);
#elif defined(TCP_USER_TIMEOUT)
    unsigned v = (unsigned)sec * 1000;
    setsockopt(s, IPPROTO_TCP, TCP_USER_TIMEOUT, &v, sizeof v);
#endif
}
static void setKeepAlive(sock_t s) {
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, (const char*)&one, sizeof one);
#if defined(_WIN32)
    tcp_keepalive k{1, 30000, 5000}; DWORD got = 0;
    WSAIoctl(s, SIO_KEEPALIVE_VALS, &k, sizeof k, nullptr, 0, &got, nullptr, nullptr);
#elif defined(TCP_KEEPIDLE)
    int idle = 30, every = 5;
    setsockopt(s, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof idle);
    setsockopt(s, IPPROTO_TCP, TCP_KEEPINTVL, &every, sizeof every);
#endif
}
enum { DROP_SEC = 30, DROP_GAME_SEC = 15, GAME_SNDBUF = 65536 };

bool ISock::readFully(uint8_t* buf, size_t n) {
    size_t got = 0;
    while (got < n) { long r = read(buf + got, n - got); if (r <= 0) return false; got += (size_t)r; }
    return true;
}

// ------------------------------------------------------------------ plain TCP
class TcpSock : public ISock {
public:
    explicit TcpSock(sock_t fd) : fd_(fd) { setNonBlock(fd_, true); }
    ~TcpSock() override { if (!host_.empty()) unlist(this, host_); close(); if (fd_ != BADSOCK) closeSock(fd_); }
    sock_t fd() const { return fd_; }
    long read(uint8_t* b, size_t n) override {
        int waited = 0;
        while (!closed_) {
            long r = ::recv(fd_, (char*)b, (int)n, 0);
            if (r > 0) return r;
            if (r == 0) return 0;
            int e = lastErr();
            if (!WOULDBLOCK(e)) return -1;
            int ms = 200;
            pollFd(fd_, POLLIN_, ms);
            waited += ms;
            if (timeoutMs_ > 0 && waited >= timeoutMs_) return -1;
        }
        return -1;
    }
    bool writeAll(const uint8_t* b, size_t n) override {
        std::lock_guard<std::mutex> g(wl_);
        size_t off = 0;
        while (off < n) {
            if (closed_) return false;
            long r = ::send(fd_, (const char*)b + off, (int)(n - off), SEND_FLAGS);
            if (r > 0) { off += (size_t)r; continue; }
            int e = lastErr();
            if (r < 0 && WOULDBLOCK(e)) { pollFd(fd_, POLLOUT_, 200); continue; }
            return false;
        }
        return true;
    }
    void shutdownWrite() override {
#if defined(_WIN32)
        ::shutdown(fd_, SD_SEND);
#else
        ::shutdown(fd_, SHUT_WR);
#endif
    }
    void close() override {
        if (closed_.exchange(true)) return;
#if defined(_WIN32)
        ::shutdown(fd_, SD_BOTH);
#else
        ::shutdown(fd_, SHUT_RDWR);
#endif
    }
    void setReadTimeout(int ms) override { timeoutMs_ = ms; }
    bool closed() const { return closed_; }
    bool alive() override {
        if (closed_) return false;
        char b; long r = ::recv(fd_, &b, 1, MSG_PEEK);
        return r > 0 || (r < 0 && WOULDBLOCK(lastErr()));
    }
    void lowLatency() override {
        int v = GAME_SNDBUF;                       // a stall stays short: no seconds of old packets that go out first afterwards
        setsockopt(fd_, SOL_SOCKET, SO_SNDBUF, (const char*)&v, sizeof v);
        setDropTime(fd_, DROP_GAME_SEC);
    }
    // Connections to a server are listed by its name; false: the network changed while this one was being opened.
    static unsigned epochOf(const std::string& host) { std::lock_guard<std::mutex> g(listMu()); return list()[host].epoch; }
    bool enlist(const std::string& host, unsigned epoch) {
        std::lock_guard<std::mutex> g(listMu());
        auto& e = list()[host];
        if (e.epoch != epoch) return false;
        host_ = host; e.open.insert(this);
        return true;
    }
    static void drop(const std::string& host) {
        std::lock_guard<std::mutex> g(listMu());               // unlist() waits for this: none of them can go away meanwhile
        auto& e = list()[host];
        e.epoch++;
        for (auto* s : e.open) s->close();
    }
    static int count(const std::string& host) { std::lock_guard<std::mutex> g(listMu()); return (int)list()[host].open.size(); }
private:
    struct Listed { unsigned epoch = 0; std::set<TcpSock*> open; };
    static std::mutex& listMu() { static std::mutex* m = new std::mutex; return *m; }       // never destroyed: threads may outlive main()
    static std::map<std::string, Listed>& list() { static auto* l = new std::map<std::string, Listed>; return *l; }
    static void unlist(TcpSock* s, const std::string& host) { std::lock_guard<std::mutex> g(listMu()); list()[host].open.erase(s); }
    std::string host_;
    sock_t fd_;
    std::atomic<bool> closed_{false};
    std::mutex wl_;
    int timeoutMs_ = 0;
};

namespace {
struct AddrEntry { std::vector<std::string> ips; std::chrono::steady_clock::time_point at; bool pinned = false, old = false; bool fresh() const { return !old && std::chrono::steady_clock::now() - at < std::chrono::minutes(10); } };
std::mutex g_addrMu;
std::map<std::string, AddrEntry> g_addr;

std::set<std::string> g_looking;                   // being looked up again in the background (g_addrMu)

// ---- the PC's own DNS
bool realV4(const std::string& ip) {              // blockers and "fake IP" programs answer with addresses that lead nowhere
    in_addr a; if (inet_pton(AF_INET, ip.c_str(), &a) != 1) return false;
    const uint32_t v = ntohl(a.s_addr);
    return v >> 24 != 0 && v >> 24 != 127 && v >> 17 != (198u << 7 | 18u >> 1) && v >> 28 < 14;
}
bool anyV4(const std::vector<std::string>& l) { for (auto& s : l) if (realV4(s)) return true; return false; }

std::vector<std::string> ownLookup(const std::string& host) {
    addrinfo hints; memset(&hints, 0, sizeof hints);
    hints.ai_socktype = SOCK_STREAM; hints.ai_family = AF_UNSPEC;
    addrinfo* res = nullptr;
    int rc = getaddrinfo(host.c_str(), nullptr, &hints, &res);
    std::vector<std::string> v4, v6;
    if (rc == 0) {
        for (addrinfo* a = res; a; a = a->ai_next) {
            char buf[INET6_ADDRSTRLEN] = {0};
            if (a->ai_family == AF_INET) inet_ntop(AF_INET, &((sockaddr_in*)a->ai_addr)->sin_addr, buf, sizeof buf), v4.push_back(buf);
            else if (a->ai_family == AF_INET6) inet_ntop(AF_INET6, &((sockaddr_in6*)a->ai_addr)->sin6_addr, buf, sizeof buf), v6.push_back(buf);
        }
        freeaddrinfo(res);
    }
    v4.insert(v4.end(), v6.begin(), v6.end());
    return v4;
}

// ---- other DNS servers, asked by ourselves: the provider's DNS is down or blocks the name, or a closed VPN program left a dead one behind
std::mutex g_spareMu; std::vector<std::string> g_spare{"1.1.1.1", "8.8.8.8", "9.9.9.9"}; bool g_spareHttps = true;
std::map<std::string, std::vector<std::string>> g_last;      // the last good addresses of each name (g_addrMu)

std::vector<uint8_t> dnsAsk(const std::string& host, uint16_t id) {
    std::vector<uint8_t> q{(uint8_t)(id >> 8), (uint8_t)id, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0};
    for (size_t at = 0; at < host.size();) {
        size_t e = host.find('.', at); if (e == std::string::npos) e = host.size();
        if (e == at || e - at > 63) return {};
        q.push_back((uint8_t)(e - at)); q.insert(q.end(), host.begin() + (long)at, host.begin() + (long)e); at = e + 1;
    }
    for (uint8_t b : {0, 0, 1, 0, 1}) q.push_back(b);       // root, type A, class IN
    return q;
}
bool dnsSkipName(const std::vector<uint8_t>& b, size_t& at) {
    while (at < b.size()) {
        const uint8_t n = b[at];
        if (!n) { at++; return true; }
        if (n >= 192) { at += 2; return at <= b.size(); }
        at += 1 + (size_t)n;
    }
    return false;
}
// True: an answer to our question (maybe without an address).
bool dnsRead(const std::vector<uint8_t>& b, const std::vector<uint8_t>& q, std::vector<std::string>& ips) {
    if (b.size() < q.size() || b[0] != q[0] || b[1] != q[1] || !(b[2] & 0x80)) return false;
    size_t at = 12; const int qd = b[4] << 8 | b[5], an = b[6] << 8 | b[7];
    for (int i = 0; i < qd; i++) { if (!dnsSkipName(b, at)) return false; at += 4; }
    for (int i = 0; i < an; i++) {
        if (!dnsSkipName(b, at) || at + 10 > b.size()) break;
        const int type = b[at] << 8 | b[at + 1]; const size_t n = (size_t)(b[at + 8] << 8 | b[at + 9]); at += 10;
        if (at + n > b.size()) break;
        if (type == 1 && n == 4) {
            const std::string ip = std::to_string(b[at]) + "." + std::to_string(b[at + 1]) + "." + std::to_string(b[at + 2]) + "." + std::to_string(b[at + 3]);
            if (realV4(ip) && std::find(ips.begin(), ips.end(), ip) == ips.end()) ips.push_back(ip);
        }
        at += n;
    }
    return true;
}
std::vector<std::string> spareUdp(const std::string& host, const std::vector<std::string>& servers) {
    std::vector<std::string> ips;
    std::vector<uint8_t> id(2); randomBytes(id.data(), 2);
    const auto q = dnsAsk(host, (uint16_t)(id[0] << 8 | id[1])); if (q.empty()) return ips;
    std::vector<sockaddr_in> to;
    for (auto& s : servers) {
        sockaddr_in a; memset(&a, 0, sizeof a); a.sin_family = AF_INET; const size_t c = s.find(':');
        a.sin_port = htons((uint16_t)(c == std::string::npos ? 53 : atoi(s.c_str() + c + 1)));
        if (inet_pton(AF_INET, s.substr(0, c).c_str(), &a.sin_addr) == 1) to.push_back(a);
    }
    sock_t s = ::socket(AF_INET, SOCK_DGRAM, 0); if (s == BADSOCK) return ips;
    setNonBlock(s, true);
    size_t answered = 0;
    for (int round = 0; round < 4 && ips.empty() && answered < to.size(); round++) {
        for (auto& a : to) ::sendto(s, (const char*)q.data(), (int)q.size(), SEND_FLAGS, (sockaddr*)&a, sizeof a);
        for (const auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(600); ips.empty() && answered < to.size();) {
            const long left = (long)std::chrono::duration_cast<std::chrono::milliseconds>(end - std::chrono::steady_clock::now()).count();
            if (left <= 0) break;
            if (pollFd(s, POLLIN_, (int)left) <= 0) continue;
            std::vector<uint8_t> b(1500); sockaddr_in from; socklen_t fl = sizeof from;
            const long n = ::recvfrom(s, (char*)b.data(), (int)b.size(), 0, (sockaddr*)&from, &fl);
            if (n <= 0) { std::this_thread::sleep_for(std::chrono::milliseconds(20)); continue; }      // "port unreachable" of one of them
            bool ours = false; for (auto& a : to) ours |= a.sin_addr.s_addr == from.sin_addr.s_addr && a.sin_port == from.sin_port;
            b.resize((size_t)n);
            if (ours && dnsRead(b, q, ips)) answered++;
        }
    }
    closeSock(s);
    return ips;
}
}  // namespace
static std::vector<std::string> spareHttps(const std::string& host);
namespace {
std::vector<std::string> spareLookup(const std::string& host) {
    std::vector<std::string> servers; bool https;
    { std::lock_guard<std::mutex> g(g_spareMu); servers = g_spare; https = g_spareHttps; }
    std::vector<std::string> ips = spareUdp(host, servers);
    if (ips.empty() && https) ips = spareHttps(host);       // port 53 is blocked or answered by somebody else
    return ips;
}

// The PC's DNS first. Without a usable IPv4 address from it (or any answer within 1.5 s) the others are asked too, and the first address counts.
std::vector<std::string> findHost(const std::string& host) {
    NetAddr lit;
    if (lit.parse(host) || host.find('.') == std::string::npos) return ownLookup(host);
    struct S { std::mutex m; std::condition_variable cv; bool own = false, spare = false; std::vector<std::string> a, b; };
    auto s = std::make_shared<S>();
    auto go = [&](bool own) {
        auto f = [s, host, own] {
            std::vector<std::string> r; try { r = own ? ownLookup(host) : spareLookup(host); } catch (...) {}
            { std::lock_guard<std::mutex> l(s->m); (own ? s->a : s->b) = r; (own ? s->own : s->spare) = true; }
            s->cv.notify_all();
        };
        try { std::thread(f).detach(); } catch (...) { f(); }
    };
    go(true);
    std::unique_lock<std::mutex> l(s->m);
    s->cv.wait_for(l, std::chrono::milliseconds(1500), [&] { return s->own; });
    if (anyV4(s->a)) return s->a;
    l.unlock(); go(false); l.lock();
    s->cv.wait_for(l, std::chrono::seconds(20), [&] { return anyV4(s->a) || !s->b.empty() || (s->own && s->spare); });
    if (anyV4(s->a) || s->b.empty()) return s->a;           // also: a server that has only an IPv6 address
    std::vector<std::string> r = s->b;
    for (auto& ip : s->a) if (ip.find(':') != std::string::npos) r.push_back(ip);
    return r;
}

std::vector<std::string> lookup(const std::string& host, const std::string& key) {
    std::vector<std::string> v4 = findHost(host);
    std::lock_guard<std::mutex> g(g_addrMu);
    auto it = g_addr.find(key);
    if (it != g_addr.end() && it->second.pinned) return it->second.ips;          // TUN mode came up meanwhile: its addresses count
    if (v4.empty()) { auto l = g_last.find(key); if (l != g_last.end()) return l->second; }      // no DNS at all right now: where the server was last
    else if (anyV4(v4)) g_last[key] = v4;
    if (!v4.empty()) g_addr[key] = AddrEntry{v4, std::chrono::steady_clock::now()};
    return v4;
}

// A known address is used at once, an old one is renewed behind it: right after a network change Windows' DNS is often not ready
// for seconds, and every new connection waited for it.
std::vector<std::string> resolve(const std::string& host, std::string& err) {
    std::string key = host;
    for (auto& c : key) c = (char)tolower((unsigned char)c);
    {
        std::lock_guard<std::mutex> g(g_addrMu);
        auto it = g_addr.find(key);
        if (it != g_addr.end()) {
            if (!it->second.pinned && !it->second.fresh() && g_looking.insert(key).second)
                std::thread([host, key] { try { lookup(host, key); } catch (...) {} std::lock_guard<std::mutex> l(g_addrMu); g_looking.erase(key); }).detach();
            return it->second.ips;
        }
    }
    std::vector<std::string> ips = lookup(host, key);
    if (ips.empty()) err = "cannot resolve server address";
    return ips;
}

std::map<std::string, unsigned> g_via;             // routeHostVia (g_addrMu)
unsigned viaOf(const std::string& host) {
    std::string k = host; for (auto& c : k) c = (char)tolower((unsigned char)c);
    std::lock_guard<std::mutex> g(g_addrMu);
    auto it = g_via.find(k); return it == g_via.end() ? 0 : it->second;
}
void useAdapter(sock_t s, unsigned ifIndex) {
    if (!ifIndex) return;
#if defined(_WIN32)
    DWORD v = htonl(ifIndex);                      // IPv4: network byte order
    setsockopt(s, IPPROTO_IP, IP_UNICAST_IF, (const char*)&v, sizeof v);
#else
    (void)s;
#endif
}

// stopped: the network changed, this attempt belongs to the old one
sock_t connectOne(const std::string& ip, int port, int timeoutMs, unsigned via, const std::function<bool()>& stopped) {
    sockaddr_storage ss; memset(&ss, 0, sizeof ss); int len;
    int fam;
    if (inet_pton(AF_INET, ip.c_str(), &((sockaddr_in*)&ss)->sin_addr) == 1) {
        fam = AF_INET; ((sockaddr_in*)&ss)->sin_family = AF_INET; ((sockaddr_in*)&ss)->sin_port = htons((uint16_t)port); len = sizeof(sockaddr_in);
    } else if (inet_pton(AF_INET6, ip.c_str(), &((sockaddr_in6*)&ss)->sin6_addr) == 1) {
        fam = AF_INET6; ((sockaddr_in6*)&ss)->sin6_family = AF_INET6; ((sockaddr_in6*)&ss)->sin6_port = htons((uint16_t)port); len = sizeof(sockaddr_in6);
    } else return BADSOCK;
    sock_t s = ::socket(fam, SOCK_STREAM, 0);
    if (s == BADSOCK) return BADSOCK;
    setNonBlock(s, true);
    int one = 1;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char*)&one, sizeof one);
    setKeepAlive(s);
    if (fam == AF_INET) useAdapter(s, via);
    int r = ::connect(s, (sockaddr*)&ss, len);
    if (r != 0) {
        if (!WOULDBLOCK(lastErr())) { closeSock(s); return BADSOCK; }
        int ev = 0, soerr = 0;
        // in short steps: ends at once on a network change, and when an old Windows' WSAPoll does not report a refused connection
        for (const auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs); ev <= 0 && !soerr && !stopped();) {
            const long left = (long)std::chrono::duration_cast<std::chrono::milliseconds>(until - std::chrono::steady_clock::now()).count();
            if (left <= 0) break;
            ev = pollFd(s, POLLOUT_, (int)std::min(left, 100L));
            socklen_t sl = sizeof soerr;
            getsockopt(s, SOL_SOCKET, SO_ERROR, (char*)&soerr, &sl);
        }
        if (ev <= 0 || soerr != 0) { closeSock(s); return BADSOCK; }
    }
    setDropTime(s, DROP_SEC);
    return s;
}
}  // namespace

SockPtr tcpConnect(const std::string& host, int port, int timeoutMs, std::string& err) {
    std::string h = host;
    if (h.size() > 2 && h.front() == '[' && h.back() == ']') h = h.substr(1, h.size() - 2);
    std::vector<std::string> ips = resolve(h, err);
    if (ips.empty()) return nullptr;
    const unsigned via = viaOf(h);
    std::string key = h; for (auto& c : key) c = (char)tolower((unsigned char)c);
    const unsigned epoch = TcpSock::epochOf(key);
    auto stopped = [&] { return TcpSock::epochOf(key) != epoch; };
    for (size_t i = 0; i < ips.size() && !stopped(); i++) {
        sock_t s = connectOne(ips[i], port, i + 1 == ips.size() ? timeoutMs : std::min(timeoutMs, 4000), via, stopped);
        if (s == BADSOCK) continue;
        auto t = std::make_shared<TcpSock>(s);
        if (t->enlist(key, epoch)) return t;
        break;
    }
    if (stopped()) { err = "the network changed"; return nullptr; }
    { std::lock_guard<std::mutex> g(g_addrMu); auto it = g_addr.find(key); if (it != g_addr.end()) it->second.old = true; }   // maybe the server moved: looked up again
    err = "connection failed";
    return nullptr;
}

static std::string lowerKey(const std::string& host) {
    std::string k = host;
    if (k.size() > 2 && k.front() == '[' && k.back() == ']') k = k.substr(1, k.size() - 2);
    for (auto& c : k) c = (char)tolower((unsigned char)c);
    return k;
}
std::vector<std::string> resolveV4(const std::string& host, std::string& err) {
    std::vector<std::string> all = resolve(lowerKey(host), err), v4;
    for (auto& ip : all) { in_addr a; if (inet_pton(AF_INET, ip.c_str(), &a) == 1) v4.push_back(ip); }
    if (v4.empty() && err.empty()) err = "no IPv4 address for server";
    return v4;
}
void pinHost(const std::string& host, const std::vector<std::string>& ips) {
    std::lock_guard<std::mutex> g(g_addrMu);
    AddrEntry e; e.ips = ips; e.at = std::chrono::steady_clock::now(); e.pinned = true;
    g_addr[lowerKey(host)] = e;
}
void unpinHost(const std::string& host) {
    std::lock_guard<std::mutex> g(g_addrMu);
    auto it = g_addr.find(lowerKey(host));
    if (it != g_addr.end() && it->second.pinned) g_addr.erase(it);
}

void setSpareDns(const std::vector<std::string>& servers, bool https) { std::lock_guard<std::mutex> g(g_spareMu); g_spare = servers; g_spareHttps = https; }
// DNS over HTTPS (RFC 8484) at addresses that need no lookup themselves.
static std::vector<std::string> spareHttps(const std::string& host) {
    std::vector<std::string> ips;
    if (!tlsAvailable()) return ips;
    const auto q = dnsAsk(host, 0); if (q.empty()) return ips;
    std::string b64 = base64Encode(q.data(), q.size());
    for (auto& c : b64) c = c == '+' ? '-' : c == '/' ? '_' : c;
    while (!b64.empty() && b64.back() == '=') b64.pop_back();
    const std::pair<const char*, const char*> where[] = {{"1.1.1.1", "cloudflare-dns.com"}, {"8.8.8.8", "dns.google"}};
    for (const auto& at : where) {
        std::string err; SockPtr s = tcpConnect(at.first, 443, 3000, err);
        if (s) s = tlsWrap(s, at.second, false, err);
        if (!s) continue;
        s->setReadTimeout(4000);
        const std::string rq = "GET /dns-query?dns=" + b64 + " HTTP/1.1\r\nHost: " + at.second + "\r\nAccept: application/dns-message\r\nConnection: close\r\n\r\n";
        std::string head;
        if (s->writeAll((const uint8_t*)rq.data(), rq.size()) && readHttpHead(*s, head) && httpStatusLine(head).find(" 200") != std::string::npos) {
            for (auto& c : head) c = (char)tolower((unsigned char)c);
            const size_t c = head.find("\r\ncontent-length:"); const long n = c == std::string::npos ? 0 : atol(head.c_str() + c + 17);
            std::vector<uint8_t> b(n > 0 && n < 65536 ? (size_t)n : 0);
            if (!b.empty() && s->readFully(b.data(), b.size())) dnsRead(b, q, ips);
        }
        s->close();
        if (!ips.empty()) break;
    }
    return ips;
}
void netThread() {
#if defined(_WIN32)
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL);
#endif
}

bool isPinned(const std::string& host) {
    std::lock_guard<std::mutex> g(g_addrMu);
    auto it = g_addr.find(lowerKey(host));
    return it != g_addr.end() && it->second.pinned;
}
void dropConnections(const std::vector<std::string>& hosts) {
    for (auto& h : hosts) {
        const std::string k = lowerKey(h);
        TcpSock::drop(k);
        std::lock_guard<std::mutex> g(g_addrMu);
        auto it = g_addr.find(k); if (it != g_addr.end()) it->second.old = true;
    }
}
int openConnections(const std::string& host) { return TcpSock::count(lowerKey(host)); }
void routeHostVia(const std::string& host, unsigned ifIndex) {
    std::lock_guard<std::mutex> g(g_addrMu);
    if (ifIndex) g_via[lowerKey(host)] = ifIndex; else g_via.erase(lowerKey(host));
}

// ------------------------------------------------------------------ UDP (AJKDNS)
UdpSock::~UdpSock() { close(); if (fd_ != -1) { closeSock((sock_t)fd_); fd_ = -1; } }
void UdpSock::close() { closed_ = true; }
UdpPtr UdpSock::connect(const std::string& host, int port, std::string& err) {
    std::string h = host;
    if (h.size() > 2 && h.front() == '[' && h.back() == ']') h = h.substr(1, h.size() - 2);
    std::vector<std::string> ips = resolve(h, err);
    if (ips.empty()) return nullptr;
    for (const auto& ip : ips) {
        sockaddr_storage ss; memset(&ss, 0, sizeof ss); int len, fam;
        if (inet_pton(AF_INET, ip.c_str(), &((sockaddr_in*)&ss)->sin_addr) == 1) {
            fam = AF_INET; ((sockaddr_in*)&ss)->sin_family = AF_INET; ((sockaddr_in*)&ss)->sin_port = htons((uint16_t)port); len = sizeof(sockaddr_in);
        } else if (inet_pton(AF_INET6, ip.c_str(), &((sockaddr_in6*)&ss)->sin6_addr) == 1) {
            fam = AF_INET6; ((sockaddr_in6*)&ss)->sin6_family = AF_INET6; ((sockaddr_in6*)&ss)->sin6_port = htons((uint16_t)port); len = sizeof(sockaddr_in6);
        } else continue;
        sock_t s = ::socket(fam, SOCK_DGRAM, 0);
        if (s == BADSOCK) continue;
        int big = 8 * 1024 * 1024;     // at full speed this is a high packet-rate stream: avoid silent kernel drops
        setsockopt(s, SOL_SOCKET, SO_RCVBUF, (const char*)&big, sizeof big);
        setsockopt(s, SOL_SOCKET, SO_SNDBUF, (const char*)&big, sizeof big);
#if defined(_WIN32)
        { BOOL no = FALSE; DWORD ret = 0; WSAIoctl(s, _WSAIOW(IOC_VENDOR, 12), &no, sizeof no, nullptr, 0, &ret, nullptr, nullptr); }   // SIO_UDP_CONNRESET off: ICMP unreachable must not kill the socket
#endif
        if (fam == AF_INET) useAdapter(s, viaOf(h));
        if (::connect(s, (sockaddr*)&ss, len) != 0) { closeSock(s); continue; }
        setNonBlock(s, true);
        auto u = std::make_shared<UdpSock>();
        u->fd_ = (intptr_t)s;
        return u;
    }
    err = "cannot open UDP socket";
    return nullptr;
}
UdpPtr UdpSock::bindLocal(int& port) {
    sock_t s = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (s == BADSOCK) return nullptr;
    int big = 4 * 1024 * 1024;
    setsockopt(s, SOL_SOCKET, SO_RCVBUF, (const char*)&big, sizeof big);
    setsockopt(s, SOL_SOCKET, SO_SNDBUF, (const char*)&big, sizeof big);
#if defined(_WIN32)
    { BOOL no = FALSE; DWORD ret = 0; WSAIoctl(s, _WSAIOW(IOC_VENDOR, 12), &no, sizeof no, nullptr, 0, &ret, nullptr, nullptr); }
#endif
    sockaddr_in a; memset(&a, 0, sizeof a);
    a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t l = sizeof a;
    if (::bind(s, (sockaddr*)&a, sizeof a) != 0 || getsockname(s, (sockaddr*)&a, &l) != 0) { closeSock(s); return nullptr; }
    port = ntohs(a.sin_port);
    setNonBlock(s, true);
    auto u = std::make_shared<UdpSock>();
    u->fd_ = (intptr_t)s; u->local_ = true;
    return u;
}
bool UdpSock::send(const uint8_t* d, size_t n) {
    if (closed_ || fd_ == -1) return false;
    if (local_) {
        sockaddr_in a; memset(&a, 0, sizeof a);
        a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); a.sin_port = htons((uint16_t)peer_.load());
        return ::sendto((sock_t)fd_, (const char*)d, (int)n, SEND_FLAGS, (sockaddr*)&a, sizeof a) == (long)n;
    }
    long r = ::send((sock_t)fd_, (const char*)d, (int)n, SEND_FLAGS);
    return r == (long)n;      // a full socket buffer just drops the query; the reliable layer resends
}
long UdpSock::recv(uint8_t* buf, size_t n, int timeoutMs) {
    if (closed_ || fd_ == -1) return -1;
    int ev = pollFd((sock_t)fd_, POLLIN_, timeoutMs);
    if (closed_) return -1;
    if (ev <= 0) return 0;
    long r;
    if (local_) {
        sockaddr_in from; socklen_t fl = sizeof from;
        r = ::recvfrom((sock_t)fd_, (char*)buf, (int)n, 0, (sockaddr*)&from, &fl);
        if (r > 0) peer_ = ntohs(from.sin_port);
    } else r = ::recv((sock_t)fd_, (char*)buf, (int)n, 0);
    if (r >= 0) return r;
    return 0;               // transient errors (e.g. ICMP port unreachable) are not fatal for UDP
}

// ------------------------------------------------------------------ UDP server type
std::vector<std::string> resolveAll(const std::string& host, std::string& err) { return resolve(lowerKey(host), err); }
void doubtHost(const std::string& host) {
    std::lock_guard<std::mutex> g(g_addrMu);
    auto it = g_addr.find(lowerKey(host)); if (it != g_addr.end()) it->second.old = true;
}
bool NetAddr::parse(const std::string& s) {
    v6 = false; memset(ip, 0, sizeof ip);
    if (inet_pton(AF_INET, s.c_str(), ip) == 1) return true;
    v6 = true;
    return inet_pton(AF_INET6, s.c_str(), ip) == 1;
}
bool NetAddr::operator==(const NetAddr& o) const { return v6 == o.v6 && memcmp(ip, o.ip, v6 ? 16 : 4) == 0; }
static int fillAddr(sockaddr_storage& ss, const NetAddr& a, int port) {
    memset(&ss, 0, sizeof ss);
    if (a.v6) { auto* x = (sockaddr_in6*)&ss; x->sin6_family = AF_INET6; x->sin6_port = htons((uint16_t)port); memcpy(&x->sin6_addr, a.ip, 16); return sizeof *x; }
    auto* x = (sockaddr_in*)&ss; x->sin_family = AF_INET; x->sin_port = htons((uint16_t)port); memcpy(&x->sin_addr, a.ip, 4); return sizeof *x;
}
UdpPort::~UdpPort() { if (fd_ != -1) closeSock((sock_t)fd_); }
std::shared_ptr<UdpPort> UdpPort::open(bool v6, const std::string& viaHost, std::string& err) {
    sock_t s = ::socket(v6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0);
    if (s == BADSOCK) { err = "no UDP socket (error " + std::to_string(lastErr()) + ")"; return nullptr; }
    for (int n = 8 << 20; n >= 256 << 10 && setsockopt(s, SOL_SOCKET, SO_RCVBUF, (const char*)&n, sizeof n) != 0; n /= 2) {}
    for (int n = 2 << 20; n >= 128 << 10 && setsockopt(s, SOL_SOCKET, SO_SNDBUF, (const char*)&n, sizeof n) != 0; n /= 2) {}
#if defined(_WIN32)
    { BOOL no = FALSE; DWORD ret = 0; WSAIoctl(s, _WSAIOW(IOC_VENDOR, 12), &no, sizeof no, nullptr, 0, &ret, nullptr, nullptr); }   // a closed server port must not stop the socket
#endif
    if (!v6) useAdapter(s, viaOf(lowerKey(viaHost)));
    sockaddr_storage ss; NetAddr any; any.v6 = v6;
    if (::bind(s, (sockaddr*)&ss, (socklen_t)fillAddr(ss, any, 0)) != 0) { err = "no UDP port (error " + std::to_string(lastErr()) + ")"; closeSock(s); return nullptr; }
    setNonBlock(s, true);
    auto u = std::make_shared<UdpPort>();
    u->fd_ = (intptr_t)s; u->v6_ = v6;
    return u;
}
bool UdpPort::sendTo(const NetAddr& to, int port, const uint8_t* d, size_t n) {
    if (closed_ || to.v6 != v6_) return false;
    sockaddr_storage ss; const int len = fillAddr(ss, to, port);
    for (int i = 0; i < 3; i++) {
        if (::sendto((sock_t)fd_, (const char*)d, (int)n, SEND_FLAGS, (sockaddr*)&ss, (socklen_t)len) == (long)n) return true;
        if (!WOULDBLOCK(lastErr())) return false;                      // no network right now: the repeats go on until there is one
        pollFd((sock_t)fd_, POLLOUT_, 20);
    }
    return false;
}
long UdpPort::recvFrom(uint8_t* buf, size_t n, int timeoutMs, NetAddr& from, int& port) {
    if (closed_) return -1;
    if (timeoutMs > 0 && pollFd((sock_t)fd_, POLLIN_, timeoutMs) <= 0) return closed_ ? -1 : 0;
    sockaddr_storage ss; socklen_t l = sizeof ss;
    const long r = ::recvfrom((sock_t)fd_, (char*)buf, (int)n, 0, (sockaddr*)&ss, &l);
    if (closed_) return -1;
    if (r <= 0) return 0;
    from.v6 = ss.ss_family == AF_INET6;
    if (from.v6) { memcpy(from.ip, &((sockaddr_in6*)&ss)->sin6_addr, 16); port = ntohs(((sockaddr_in6*)&ss)->sin6_port); }
    else { memcpy(from.ip, &((sockaddr_in*)&ss)->sin_addr, 4); port = ntohs(((sockaddr_in*)&ss)->sin_port); }
    return r;
}
std::string localAddrFor(const NetAddr& to, const std::string& viaHost) {
    sock_t s = ::socket(to.v6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0);
    if (s == BADSOCK) return "";
    if (!to.v6) useAdapter(s, viaOf(lowerKey(viaHost)));
    sockaddr_storage ss; std::string r; socklen_t l = sizeof ss; char b[INET6_ADDRSTRLEN] = {0};
    if (::connect(s, (sockaddr*)&ss, (socklen_t)fillAddr(ss, to, 443)) == 0 && getsockname(s, (sockaddr*)&ss, &l) == 0
        && inet_ntop(to.v6 ? AF_INET6 : AF_INET, to.v6 ? (void*)&((sockaddr_in6*)&ss)->sin6_addr : (void*)&((sockaddr_in*)&ss)->sin_addr, b, sizeof b)) r = b;
    closeSock(s);
    return r;
}

// ------------------------------------------------------------------ listener
Listener::~Listener() { close(); }
bool Listener::listen(const std::string& addr, int port, std::string& err) {
    sock_t s = ::socket(AF_INET, SOCK_STREAM, 0);
    if (s == BADSOCK) { err = "socket() failed"; return false; }
    int one = 1;
#if !defined(_WIN32)
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char*)&one, sizeof one);
#endif
    sockaddr_in a; memset(&a, 0, sizeof a);
    a.sin_family = AF_INET; a.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, addr.c_str(), &a.sin_addr);
    if (::bind(s, (sockaddr*)&a, sizeof a) != 0 || ::listen(s, 128) != 0) {
        err = "cannot listen on the local port (port in use?)";
        closeSock(s); return false;
    }
    socklen_t l = sizeof a; getsockname(s, (sockaddr*)&a, &l);
    port_ = ntohs(a.sin_port);
    setNonBlock(s, true);
    fd_ = (intptr_t)s;
    return true;
}
SockPtr Listener::accept() {
    while (fd_ != -1) {
        sock_t s = (sock_t)fd_.load();
        int ev = pollFd(s, POLLIN_, 200);
        if (fd_ == -1) break;
        if (ev <= 0) continue;
        sock_t c = ::accept(s, nullptr, nullptr);
        if (c == BADSOCK) continue;
        int one = 1; setsockopt(c, IPPROTO_TCP, TCP_NODELAY, (const char*)&one, sizeof one);
        return std::make_shared<TcpSock>(c);
    }
    return nullptr;
}
void Listener::close() {
    intptr_t f = fd_.exchange(-1);
    if (f != -1) closeSock((sock_t)f);
}

bool readHttpHead(ISock& s, std::string& head) {
    head.clear();
    uint8_t b;
    while (head.size() < 16384) {
        long r = s.read(&b, 1);
        if (r <= 0) return false;
        head.push_back((char)b);
        size_t n = head.size();
        if (n >= 4 && head.compare(n - 4, 4, "\r\n\r\n") == 0) return true;
    }
    return false;
}
std::string httpStatusLine(const std::string& head) { size_t nl = head.find("\r\n"); return nl == std::string::npos ? head : head.substr(0, nl); }

// ------------------------------------------------------------------ TLS (OpenSSL)
#ifdef AJK_WITH_TLS
}  // namespace ajk
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#if defined(_WIN32)
  #include <wincrypt.h>
  #pragma comment(lib, "crypt32.lib")
#endif
namespace ajk {

namespace {
// TLS sessions per server: a resumed handshake needs no certificate (3-5 KB less for every connection, one round trip less with
// TLS 1.2). Kept apart by address, name and options, so a session is only used where it was made.
std::mutex g_sessMu;
std::map<std::string, SSL_SESSION*> g_sess;
int sessKeyIndex() {
    static int i = SSL_get_ex_new_index(0, nullptr, nullptr, nullptr, [](void*, void* p, CRYPTO_EX_DATA*, int, long, void*) { delete (std::string*)p; });
    return i;
}
int onNewSession(SSL* ssl, SSL_SESSION* s) {
    auto* k = (std::string*)SSL_get_ex_data(ssl, sessKeyIndex());
    if (!k) return 0;
    std::lock_guard<std::mutex> g(g_sessMu);
    if (g_sess.size() > 32 && !g_sess.count(*k)) { for (auto& e : g_sess) SSL_SESSION_free(e.second); g_sess.clear(); }
    SSL_SESSION*& e = g_sess[*k];
    if (e) SSL_SESSION_free(e);
    e = s;
    return 1;                                      // the reference is ours now
}

SSL_CTX* ctxFor(bool insecure) {
    static std::mutex mu; static SSL_CTX* secure = nullptr; static SSL_CTX* loose = nullptr;
    std::lock_guard<std::mutex> g(mu);
    SSL_CTX*& c = insecure ? loose : secure;
    if (c) return c;
    c = SSL_CTX_new(TLS_client_method());
    if (!c) return nullptr;
    SSL_CTX_set_min_proto_version(c, TLS1_2_VERSION);
    SSL_CTX_set_session_cache_mode(c, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL);
    SSL_CTX_sess_set_new_cb(c, onNewSession);
    if (insecure) { SSL_CTX_set_verify(c, SSL_VERIFY_NONE, nullptr); return c; }
    SSL_CTX_set_verify(c, SSL_VERIFY_PEER, nullptr);
#if defined(_WIN32)
    // OpenSSL has no trust store on Windows: load the system ROOT + CA stores.
    X509_STORE* st = SSL_CTX_get_cert_store(c);
    const char* names[] = {"ROOT", "CA"};
    for (const char* nm : names) {
        HCERTSTORE hs = CertOpenSystemStoreA(0, nm);
        if (!hs) continue;
        PCCERT_CONTEXT cc = nullptr;
        while ((cc = CertEnumCertificatesInStore(hs, cc)) != nullptr) {
            const unsigned char* p = cc->pbCertEncoded;
            X509* x = d2i_X509(nullptr, &p, (long)cc->cbCertEncoded);
            if (x) { X509_STORE_add_cert(st, x); X509_free(x); }
        }
        CertCloseStore(hs, 0);
    }
#else
    SSL_CTX_set_default_verify_paths(c);
#endif
    return c;
}

class TlsSock : public ISock {
public:
    TlsSock(std::shared_ptr<TcpSock> raw, SSL* ssl) : raw_(std::move(raw)), ssl_(ssl) {}
    ~TlsSock() override { close(); std::lock_guard<std::mutex> g(mu_); if (ssl_) { SSL_free(ssl_); ssl_ = nullptr; } }
    bool handshake(std::string& err, int timeoutMs) {
        int waited = 0;
        while (true) {
            int r; int e;
            { std::lock_guard<std::mutex> g(mu_); r = SSL_connect(ssl_); e = r > 0 ? 0 : SSL_get_error(ssl_, r); }
            if (r > 0) return true;
            if (e == SSL_ERROR_WANT_READ) pollFd(raw_->fd(), POLLIN_, 100);
            else if (e == SSL_ERROR_WANT_WRITE) pollFd(raw_->fd(), POLLOUT_, 100);
            else {
                char buf[200] = {0}; unsigned long ec = ERR_get_error();
                if (ec) ERR_error_string_n(ec, buf, sizeof buf);
                err = std::string("TLS handshake failed: ") + buf; return false;
            }
            waited += 100;
            if (raw_->closed()) { err = "connection closed"; return false; }
            if (waited > timeoutMs) { err = "TLS handshake timed out"; return false; }
        }
    }
    long read(uint8_t* b, size_t n) override {
        int waited = 0;
        while (!raw_->closed()) {
            int r, e;
            { std::lock_guard<std::mutex> g(mu_); r = SSL_read(ssl_, b, (int)n); e = r > 0 ? 0 : SSL_get_error(ssl_, r); }
            if (r > 0) return r;
            if (e == SSL_ERROR_ZERO_RETURN) return 0;
            if (e == SSL_ERROR_WANT_READ) { pollFd(raw_->fd(), POLLIN_, 200); waited += 200; }
            else if (e == SSL_ERROR_WANT_WRITE) { pollFd(raw_->fd(), POLLOUT_, 50); }
            else return (e == SSL_ERROR_SYSCALL) ? 0 : -1;       // abrupt close without close_notify
            if (timeoutMs_ > 0 && waited >= timeoutMs_) return -1;
        }
        return -1;
    }
    bool writeAll(const uint8_t* b, size_t n) override {
        std::lock_guard<std::mutex> wg(wmu_);
        size_t off = 0;
        while (off < n) {
            if (raw_->closed()) return false;
            int r, e;
            { std::lock_guard<std::mutex> g(mu_); r = SSL_write(ssl_, b + off, (int)std::min<size_t>(n - off, 16384)); e = r > 0 ? 0 : SSL_get_error(ssl_, r); }
            if (r > 0) { off += (size_t)r; continue; }
            if (e == SSL_ERROR_WANT_READ) pollFd(raw_->fd(), POLLIN_, 20);
            else if (e == SSL_ERROR_WANT_WRITE) pollFd(raw_->fd(), POLLOUT_, 100);
            else return false;
        }
        return true;
    }
    bool alive() override { return raw_->alive(); }
    void lowLatency() override { raw_->lowLatency(); }
    void shutdownWrite() override { raw_->shutdownWrite(); }
    void close() override { raw_->close(); }
    void setReadTimeout(int ms) override { timeoutMs_ = ms; }
private:
    std::shared_ptr<TcpSock> raw_;
    SSL* ssl_;
    std::mutex mu_, wmu_;
    int timeoutMs_ = 0;
};
}  // namespace

bool tlsAvailable() { return true; }

SockPtr tlsWrap(SockPtr rawIn, const std::string& sni, bool insecure, std::string& err, bool h2, bool tls12only) {
    auto raw = std::dynamic_pointer_cast<TcpSock>(rawIn);
    if (!raw) { err = "TLS needs a plain TCP socket"; return nullptr; }
    SSL_CTX* ctx = ctxFor(insecure);
    if (!ctx) { err = "TLS init failed"; raw->close(); return nullptr; }
    SSL* ssl = SSL_new(ctx);
    if (!ssl) { err = "TLS init failed"; raw->close(); return nullptr; }
    SSL_set_fd(ssl, (int)raw->fd());
    bool isIp = false;
    { unsigned char tmp[16]; isIp = inet_pton(AF_INET, sni.c_str(), tmp) == 1 || inet_pton(AF_INET6, sni.c_str(), tmp) == 1; }
    if (h2) { static const unsigned char alpn[] = {2, 'h', '2'}; SSL_set_alpn_protos(ssl, alpn, sizeof alpn); }
    if (tls12only) SSL_set_max_proto_version(ssl, TLS1_2_VERSION);
    if (!isIp) SSL_set_tlsext_host_name(ssl, sni.c_str());
    if (!insecure) {
        if (isIp) X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), sni.c_str());
        else SSL_set1_host(ssl, sni.c_str());
    }
    {
        sockaddr_storage ss; memset(&ss, 0, sizeof ss); socklen_t sl = sizeof ss; char ip[INET6_ADDRSTRLEN] = {0}; int port = 0;
        getpeername(raw->fd(), (sockaddr*)&ss, &sl);
        if (ss.ss_family == AF_INET) { inet_ntop(AF_INET, &((sockaddr_in*)&ss)->sin_addr, ip, sizeof ip); port = ntohs(((sockaddr_in*)&ss)->sin_port); }
        else if (ss.ss_family == AF_INET6) { inet_ntop(AF_INET6, &((sockaddr_in6*)&ss)->sin6_addr, ip, sizeof ip); port = ntohs(((sockaddr_in6*)&ss)->sin6_port); }
        const std::string key = std::string(ip) + "|" + std::to_string(port) + "|" + sni + (insecure ? "|i" : "|v") + (h2 ? "h" : "") + (tls12only ? "2" : "");
        SSL_set_ex_data(ssl, sessKeyIndex(), new std::string(key));
        std::lock_guard<std::mutex> g(g_sessMu);
        auto it = g_sess.find(key);
        if (it != g_sess.end()) SSL_set_session(ssl, it->second);
    }
    auto t = std::make_shared<TlsSock>(raw, ssl);
    if (!t->handshake(err, 15000)) { raw->close(); return nullptr; }
    return t;
}
#else
bool tlsAvailable() { return false; }
SockPtr tlsWrap(SockPtr raw, const std::string&, bool, std::string& err, bool, bool) { if (raw) raw->close(); err = "this build has no TLS support"; return nullptr; }
#endif

}  // namespace ajk

namespace ajk {
bool ajkPton6(const char* s, uint8_t* out) { in6_addr a; if (inet_pton(AF_INET6, s, &a) != 1) return false; memcpy(out, &a, 16); return true; }
}
