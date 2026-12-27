// AJKTUN (core/ajaktun.cpp, core/tunplane.cpp) on a real TUN interface: the "apps" are threads in a network of their own that has nothing
// but this interface, so the kernel's TCP is the other side. Linux, as root:   ajaktun_test "ajk://..." [quick]
#include "../core/tunplane.h"
#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <net/if.h>
#include <net/route.h>
#include <linux/if_tun.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sched.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
using namespace ajk;
using Clock = std::chrono::steady_clock;
static double since(Clock::time_point t) { return std::chrono::duration<double>(Clock::now() - t).count(); }
static std::atomic<int> bad{0};
#define CHECK(x, ...) do { if (!(x)) { bad++; printf("FAILED line %d: %s ", __LINE__, #x); printf(__VA_ARGS__); printf("\n"); } } while (0)
static const char* BACK = "198.18.0.9";
static std::atomic<int> lossPct{0};

struct TunNic : tun::Nic {
    int fd, ev; uint8_t b[65536]; unsigned r = 1; std::atomic<unsigned> w{7};
    explicit TunNic(int f) : fd(f), ev(eventfd(0, EFD_NONBLOCK)) {}
    ~TunNic() override { ::close(ev); }
    static bool drop(unsigned x) { x ^= x >> 13; x *= 0x5bd1e995; x ^= x >> 15; return (int)(x % 1000) < lossPct * 10; }
    long read(const uint8_t*& p) override { for (;;) { const long n = ::read(fd, b, sizeof b); if (n < 0) return errno == EAGAIN || errno == EINTR ? 0 : -1; if (drop(r++ * 2654435761u)) continue; p = b; return n; } }
    void wait(int ms) override { pollfd p[2] = {{fd, POLLIN, 0}, {ev, POLLIN, 0}}; poll(p, 2, ms); if (p[1].revents) { uint64_t x; if (::read(ev, &x, 8) < 0) {} } }
    void wake() override { uint64_t x = 1; if (::write(ev, &x, 8) < 0) {} }
    void write(const uint8_t* a, size_t na, const uint8_t* c, size_t nc, const uint8_t* d, size_t nd) override {
        if (drop(w++ * 2654435761u)) return;
        uint8_t o[65536]; memcpy(o, a, na); if (nc) memcpy(o + na, c, nc); if (nd) memcpy(o + na + nc, d, nd);
        while (::write(fd, o, na + nc + nd) < 0 && errno == EAGAIN) { pollfd p{fd, POLLOUT, 0}; poll(&p, 1, 5); }
    }
};

static bool address(const char* name, const char* ip, const char* mask, int mtu) {
    const int s = socket(AF_INET, SOCK_DGRAM, 0); ifreq r{}; strncpy(r.ifr_name, name, IFNAMSIZ - 1);
    auto* a = (sockaddr_in*)&r.ifr_addr; a->sin_family = AF_INET; inet_pton(AF_INET, ip, &a->sin_addr); bool ok = !ioctl(s, SIOCSIFADDR, &r);
    inet_pton(AF_INET, mask, &a->sin_addr); ok = ok && !ioctl(s, SIOCSIFNETMASK, &r);
    if (mtu) { r.ifr_mtu = mtu; ok = ok && !ioctl(s, SIOCSIFMTU, &r); r.ifr_qlen = 2000; ioctl(s, SIOCSIFTXQLEN, &r); }
    ok = ok && !ioctl(s, SIOCGIFFLAGS, &r); r.ifr_flags |= IFF_UP; ok = ok && !ioctl(s, SIOCSIFFLAGS, &r);
    if (ok && mtu) { rtentry t{}; auto in = [](sockaddr& x, const char* v) { x.sa_family = AF_INET; inet_pton(AF_INET, v, &((sockaddr_in*)&x)->sin_addr); }; in(t.rt_dst, "0.0.0.0"); in(t.rt_genmask, "0.0.0.0"); in(t.rt_gateway, "10.77.0.1"); t.rt_flags = RTF_UP | RTF_GATEWAY; ok = !ioctl(s, SIOCADDRT, &t); }
    close(s); return ok;
}

// 8 bytes = how much it sends, 0 = it counts what comes and answers with the sum; UDP: an echo
static int tcpPort, udpPort;
static void servers() {
    sockaddr_in a{}; a.sin_family = AF_INET; inet_pton(AF_INET, BACK, &a.sin_addr); socklen_t l = sizeof a;
    int s = socket(AF_INET, SOCK_STREAM, 0), u = socket(AF_INET, SOCK_DGRAM, 0);
    if (bind(s, (sockaddr*)&a, l)) { perror("bind"); exit(2); }
    listen(s, 512); getsockname(s, (sockaddr*)&a, &l); tcpPort = ntohs(a.sin_port);
    a.sin_port = 0; if (bind(u, (sockaddr*)&a, l)) exit(2);
    getsockname(u, (sockaddr*)&a, &l); udpPort = ntohs(a.sin_port);
    std::thread([u] { std::vector<char> b(65536); for (;;) { sockaddr_in f; socklen_t l = sizeof f; long n = recvfrom(u, b.data(), b.size(), 0, (sockaddr*)&f, &l); if (n > 0) sendto(u, b.data(), (size_t)n, 0, (sockaddr*)&f, l); } }).detach();
    std::thread([s] { for (;;) { int c = accept(s, nullptr, nullptr); if (c < 0) continue; std::thread([c] {
        uint8_t h[8]; if (recv(c, h, 8, MSG_WAITALL) != 8) { close(c); return; }
        uint64_t n = 0; for (int i = 0; i < 8; i++) n = n << 8 | h[i];
        std::vector<uint8_t> b(65536); for (size_t i = 0; i < b.size(); i++) b[i] = (uint8_t)(i * 7);
        if (!n) { uint64_t k = 0; long r; while ((r = recv(c, b.data(), b.size(), 0)) > 0) { for (long i = 0; i < r; i++) if (b[(size_t)i] != (uint8_t)((k + (uint64_t)i) * 3)) { k = 1ull << 60; break; } k += (uint64_t)r; } const std::string t = std::to_string(k); send(c, t.data(), t.size(), MSG_NOSIGNAL); }
        while (n > 0) { long r = send(c, b.data(), std::min<uint64_t>(n, b.size()), MSG_NOSIGNAL); if (r <= 0) break; n -= (uint64_t)r; }
        close(c); }).detach(); } }).detach();
}

// ---- apps
static int dial(const char* ip, int port) { sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = htons((uint16_t)port); inet_pton(AF_INET, ip, &a.sin_addr); int s = socket(AF_INET, SOCK_STREAM, 0); if (connect(s, (sockaddr*)&a, sizeof a)) { close(s); return -1; } return s; }
static std::string down(uint64_t n, uint64_t pause = 0) {
    int s = dial(BACK, tcpPort); if (s < 0) return "no connection";
    uint8_t h[8]; for (int i = 0; i < 8; i++) h[i] = (uint8_t)(n >> (56 - 8 * i));
    send(s, h, 8, MSG_NOSIGNAL);
    std::vector<uint8_t> b(1 << 17); uint64_t at = 0; long r;
    while ((r = recv(s, b.data(), b.size(), 0)) > 0) { for (long i = 0; i < r; i++) if (b[(size_t)i] != (uint8_t)((at + (uint64_t)i) % 65536 * 7)) { close(s); return "wrong byte at " + std::to_string(at + (uint64_t)i); } at += (uint64_t)r; if (pause) usleep((useconds_t)pause); }
    close(s); return r < 0 ? "reset" : at == n ? "" : "only " + std::to_string(at) + " of " + std::to_string(n);
}
static std::string up(uint64_t n) {
    int s = dial(BACK, tcpPort); if (s < 0) return "no connection";
    uint8_t h[8] = {0}; send(s, h, 8, MSG_NOSIGNAL); std::vector<uint8_t> b(3 * 65536); 
    for (uint64_t k = 0; k < n;) { const size_t x = std::min<uint64_t>(n - k, 100000); for (size_t i = 0; i < x; i++) b[i] = (uint8_t)((k + i) * 3); for (size_t o = 0; o < x;) { long r = send(s, b.data() + o, x - o, MSG_NOSIGNAL); if (r <= 0) { close(s); return "send failed"; } o += (size_t)r; } k += x; }
    shutdown(s, SHUT_WR); std::string t; char c[64]; long r; while ((r = recv(s, c, sizeof c, 0)) > 0) t.append(c, (size_t)r);
    close(s); return t == std::to_string(n) ? "" : "server counted " + t;
}
static double cpu() { rusage u; getrusage(RUSAGE_SELF, &u); return (double)(u.ru_utime.tv_sec + u.ru_stime.tv_sec) + 1e-6 * (double)(u.ru_utime.tv_usec + u.ru_stime.tv_usec); }
static int threads() { FILE* f = popen(("ls /proc/" + std::to_string(getpid()) + "/task | wc -l").c_str(), "r"); int n = 0; if (fscanf(f, "%d", &n)) {} pclose(f); return n; }

static void many(int n, const char* what) {
    auto t0 = Clock::now(); std::vector<std::thread> a;
    for (int i = 0; i < n; i++) a.emplace_back([i] { std::string e = down(1 + (uint64_t)i * 33333); CHECK(e.empty(), "down %d: %s", i, e.c_str()); e = up((uint64_t)i * 20001); CHECK(e.empty(), "up %d: %s", i, e.c_str()); });
    for (auto& t : a) t.join();
    printf("%s: %d connections at once, down and up: %.1f s\n", what, n, since(t0));
}
static void game(double secs, const char* what) {
    int u = socket(AF_INET, SOCK_DGRAM, 0); sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = htons((uint16_t)udpPort); inet_pton(AF_INET, BACK, &a.sin_addr); if (connect(u, (sockaddr*)&a, sizeof a)) return;
    std::vector<double> ms; int sent = 0; const auto t0 = Clock::now(); timeval tv{0, 500000}; setsockopt(u, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    std::thread rd([&] { char b[2000]; for (;;) { long n = recv(u, b, sizeof b, 0); if (n <= 0) break; double x; memcpy(&x, b, 8); ms.push_back((since(t0) - x) * 1000); } });
    while (since(t0) < secs) { char p[100] = {0}; const double x = since(t0); memcpy(p, &x, 8); send(u, p, sizeof p, 0); sent++; usleep(15000); }
    rd.join(); close(u); std::sort(ms.begin(), ms.end());
    CHECK((int)ms.size() > sent * (lossPct ? 80 : 85) / 100, "%d of %d", (int)ms.size(), sent);
    if (!ms.empty()) printf("%s: %d of %d packets, %.1f ms, 95 of 100 under %.1f ms\n", what, (int)ms.size(), sent, ms[ms.size() / 2], ms[ms.size() * 95 / 100]);
}
static std::string dig(const char* ip) {
    int u = socket(AF_INET, SOCK_DGRAM, 0); sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = htons(53); inet_pton(AF_INET, ip, &a.sin_addr); if (connect(u, (sockaddr*)&a, sizeof a)) return "?";
    timeval tv{1, 0}; setsockopt(u, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    const uint8_t q[] = {0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'a', 2, 'k', 'h', 0, 0, 28, 0, 1};       // AAAA: answered at once, empty
    send(u, q, sizeof q, 0); uint8_t b[600]; const long n = recv(u, b, sizeof b, 0); close(u);
    return n >= 12 && b[0] == 0x12 && b[1] == 0x34 && b[2] & 0x80 ? "" : "no answer";
}

int main(int argc, char** argv) {
    setvbuf(stdout, nullptr, _IOLBF, 0);
    if (argc < 2) { printf("usage: ajaktun_test ajk://...\n"); return 2; }
    const bool quick = argc > 2;
    if (!address("lo:7", BACK, "255.255.255.255", 0)) { perror("lo:7 (needs root)"); return 2; }
    servers();
    auto client = std::make_shared<Client>(Profile::parse(argv[1]));
    auto proxy = std::make_shared<LocalProxy>(); std::string err;
    if (!proxy->start(client, 0, err)) { printf("%s\n", err.c_str()); return 2; }
    client->enablePool(true);
    std::shared_ptr<TunPlane> plane; std::atomic<int> tunFd{-1}, change{0}; std::atomic<bool> up1{false};
    std::thread apps([&] {
        if (unshare(CLONE_NEWNET)) { perror("unshare"); exit(2); }
        int fd = open("/dev/net/tun", O_RDWR | O_NONBLOCK); ifreq r{}; r.ifr_flags = IFF_TUN | IFF_NO_PI; strcpy(r.ifr_name, "ajk0");
        if (fd < 0 || ioctl(fd, TUNSETIFF, &r)) { perror("tun"); exit(2); }
        if (!address("ajk0", "10.77.0.2", "255.255.255.0", 1420)) { perror("ajk0"); exit(2); }
        tunFd = fd; while (!up1) usleep(1000);
        auto t0 = Clock::now(); std::string e = down(3000); CHECK(e.empty(), "%s", e.c_str()); printf("first page %.1f ms\n", since(t0) * 1000);
        const uint64_t big = quick ? 60ull << 20 : 400ull << 20;
        double c0 = cpu(); t0 = Clock::now(); e = down(big); CHECK(e.empty(), "%s", e.c_str()); printf("down: %.0f Mbit/s, %.1f CPU-s per GB (server and apps included)\n", (double)big * 8e-6 / since(t0), (cpu() - c0) / ((double)big / 1e9));
        c0 = cpu(); t0 = Clock::now(); e = up(big); CHECK(e.empty(), "%s", e.c_str()); printf("up: %.0f Mbit/s, %.1f CPU-s per GB\n", (double)big * 8e-6 / since(t0), (cpu() - c0) / ((double)big / 1e9));
        many(quick ? 40 : 120, "clean");
        { std::atomic<bool> over{false}; std::thread dl([&] { while (!over) down(30 << 20); }); game(3, "game beside a download"); over = true; dl.join(); }
        e = down(3 << 20, 20000); CHECK(e.empty(), "an app that reads slowly: %s", e.c_str());
        e = dig("10.77.0.1"); CHECK(e.empty(), "DNS server of the adapter: %s", e.c_str()); e = dig("9.9.9.9"); CHECK(e.empty(), "another resolver: %s", e.c_str());
        CHECK(!system("ping -c 2 -i 0.2 -W 1 8.8.8.8 >/dev/null 2>&1") || system("which ping >/dev/null 2>&1"), "ping");
        { int s = dial(BACK, 9); char b; const long n = s < 0 ? -1 : recv(s, &b, 1, 0); CHECK(n < 0 || s < 0, "a closed port of the target must end in a reset, got %ld", n); if (s >= 0) close(s); }
        { int u = socket(AF_INET, SOCK_DGRAM, 0); sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = htons(443); inet_pton(AF_INET, BACK, &a.sin_addr); if (connect(u, (sockaddr*)&a, sizeof a)) {} send(u, "x", 1, 0); char b; timeval tv{1, 0}; setsockopt(u, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv); const long n = recv(u, &b, 1, 0); CHECK(n < 0 && errno == ECONNREFUSED, "QUIC must be refused at once"); close(u); }
        for (size_t n : {1400, 1500, 6000, 16000}) { int u = socket(AF_INET, SOCK_DGRAM, 0); sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = htons((uint16_t)udpPort); inet_pton(AF_INET, BACK, &a.sin_addr); if (connect(u, (sockaddr*)&a, sizeof a)) {} std::vector<char> b(n, 5), c(65536); send(u, b.data(), n, 0); timeval tv{2, 0}; setsockopt(u, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv); const long k = recv(u, c.data(), c.size(), 0); CHECK(k == (long)n && !memcmp(b.data(), c.data(), n), "datagram of %zu: %ld", n, k); close(u); }
        { const auto t1 = Clock::now(); const int s = dial("203.0.113.7", 443); CHECK(s < 0 && errno == ECONNREFUSED && since(t1) < 1, "the VPN server's own address must be refused"); }
        lossPct = 2; many(quick ? 20 : 60, "2 of 100 packets lost on the adapter"); game(2, "game with that loss"); lossPct = 0;
        {   // the network changes during a download
            std::string x; std::thread dl([&] { x = down(300ull << 20); }); usleep(400000); change = 1; while (change != 2) usleep(1000); dl.join();
            if (client->survives()) CHECK(x.empty(), "cut by a network change: %s", x.c_str());
            t0 = Clock::now(); e = down(3000); CHECK(e.empty(), "after a network change: %s", e.c_str()); printf("network change: %s, next page %.0f ms\n", x.empty() ? "the download went on" : "the app was told at once", since(t0) * 1000);
        }
        { std::vector<int> s; for (int i = 0; i < 40; i++) s.push_back(dial(BACK, tcpPort)); usleep(300000); const int most = proxy->activeFlows(); for (int x : s) close(x); usleep(1500000); printf("open connections %d -> %d, threads %d\n", most, proxy->activeFlows(), threads()); CHECK(most >= 40 && proxy->activeFlows() == 0, "%d -> %d", most, proxy->activeFlows()); }
        // stop while apps are busy
        std::vector<std::thread> a; for (int i = 0; i < 20; i++) a.emplace_back([] { down(500ull << 20); });
        usleep(300000); t0 = Clock::now(); plane->stop(); const double st = since(t0); proxy->stop(); for (auto& t : a) t.join();
        printf("stopped in %.0f ms, the apps after %.0f ms\n", st * 1000, since(t0) * 1000); CHECK(since(t0) < 2, "stop took too long");
        close(fd);
    });
    while (tunFd < 0) usleep(1000);
    plane = std::make_shared<TunPlane>(proxy, std::make_shared<TunNic>(tunFd), 1420, 0x0a4d0001);      // out here: its threads and sockets use the normal network
    plane->outside({"203.0.113.7"});
    up1 = true;
    while (change != 1) usleep(1000);
    client->resetConnections(); proxy->resetFlows(); change = 2;
    apps.join(); plane.reset(); usleep(400000);
    printf(bad ? "%d FAILED\n" : "all OK\n", (int)bad); fflush(stdout);
    _exit(bad != 0);
}
