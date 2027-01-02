// The server's address when the PC's own DNS does not give one (core/net.cpp, findHost()). Names under .invalid never exist for the system;
// little DNS servers on 127.0.0.1 stand for the public ones.   Linux: ./lookup_test
#include "../core/net.h"
#include <arpa/inet.h>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
using namespace ajk;
using Clock = std::chrono::steady_clock;
static int bad = 0;
static void check(bool ok, const char* what, const std::string& more = "") { printf("%s  %s %s\n", ok ? "ok  " : "FAIL", what, more.c_str()); if (!ok) bad++; }

enum Kind { GOOD, NXDOMAIN, ZERO, SILENT, LOSSY, WRONG_ID, CUT };
struct Dns {
    std::string at; std::atomic<int> asked{0}, kind;
    explicit Dns(int k) : kind(k) {
        int s = socket(AF_INET, SOCK_DGRAM, 0); sockaddr_in a{}; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        bind(s, (sockaddr*)&a, sizeof a); socklen_t l = sizeof a; getsockname(s, (sockaddr*)&a, &l);
        at = "127.0.0.1:" + std::to_string(ntohs(a.sin_port));
        std::thread([this, s] {
            for (;;) {
                uint8_t b[600]; sockaddr_in f; socklen_t fl = sizeof f; long n = recvfrom(s, b, 500, 0, (sockaddr*)&f, &fl); if (n < 12) continue;
                asked++;
                const int k = kind;
                if (k == SILENT || (k == LOSSY && asked < 2)) continue;
                b[2] |= 0x80;
                if (k == WRONG_ID) b[0] ^= 0x55;
                if (k == NXDOMAIN) b[3] = 3;
                else {                                                     // a CNAME first, then the address
                    b[7] = 2;
                    const uint8_t r[] = {0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 12, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4};
                    memcpy(b + n, r, sizeof r); n += sizeof r;
                    const uint8_t ip[] = {203, 0, 113, 7}, zero[4] = {0}; memcpy(b + n, k == ZERO ? zero : ip, 4); n += k == CUT ? 2 : 4;
                }
                sendto(s, b, (size_t)n, 0, (sockaddr*)&f, fl);
            }
        }).detach();
    }
};
static std::string ask(const std::string& name, double* sec = nullptr) {
    std::string e, r; auto t = Clock::now(); auto v = resolveV4(name, e);
    if (sec) *sec = std::chrono::duration<double>(Clock::now() - t).count();
    for (auto& x : v) r += x + " ";
    return r;
}

int main() {
    Dns good(GOOD), nx(NXDOMAIN), zero(ZERO), silent(SILENT), lossy(LOSSY), wrong(WRONG_ID), cut(CUT);
    double s;
    setSpareDns({good.at}, false);
    check(ask("a.invalid") == "203.0.113.7 ", "the PC's DNS has nothing, another server knows it");
    setSpareDns({silent.at, nx.at, good.at}, false);
    check(ask("b.invalid", &s) == "203.0.113.7 " && s < 1.0, "one is silent, one says no, the third answers");
    setSpareDns({zero.at, good.at}, false);
    check(ask("c.invalid") == "203.0.113.7 ", "0.0.0.0 of a blocker is no address");
    setSpareDns({lossy.at}, false);
    check(ask("d.invalid") == "203.0.113.7 " && lossy.asked == 2, "the first question got lost");
    setSpareDns({wrong.at, cut.at}, false);
    check(ask("e.invalid", &s).empty() && s < 4, "answers that are not ours or are cut off do not count");
    setSpareDns({nx.at}, false);
    check(ask("f.invalid", &s).empty() && s < 1.5, "a name that does not exist: said at once");
    setSpareDns({good.at}, false);
    check(ask("f.invalid") == "203.0.113.7 ", "... and asked again the next time");
    ask("g.invalid"); pinHost("g.invalid", {"203.0.113.7"}); unpinHost("g.invalid");
    setSpareDns({silent.at}, false);
    check(ask("g.invalid") == "203.0.113.7 ", "no DNS at all now: the last known address");
    const int before = good.asked; setSpareDns({good.at}, false);
    check(ask("127.0.0.1", &s) == "127.0.0.1 " && ask("localhost") != "" && s < 0.1 && good.asked == before, "addresses and local names never go out");
    printf(bad ? "%d FAILED\n" : "all ok\n", bad);
    fflush(stdout); _exit(bad != 0);
}
