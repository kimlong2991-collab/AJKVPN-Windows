// Linux: ./speed_test            (no server needed; prints times, exit code 0 = everything worked)
// Every server type through LocalProxy over a simulated 80 ms link: time to the first byte of a new connection, and a game
// (60 packets / s through SOCKS5 UDP): mean / p95 / worst round trip. The servers here speak VLESS (TCP, WebSocket, HTTPUpgrade) and
// AJK (WebSocket, HTTPUpgrade, XHTTP), close a connection that sends no request within 4 s like Xray, and echo.
#include "testnet.h"

struct Case { const char* name; std::string link; };

int main(int argc, char** argv) {
    const bool strict = argc > 1 && std::string(argv[1]) == "strict";
    int bad = 0;
    Servers& srv = *new Servers; Link& link = *new Link(srv.port, 40);
    const std::string at = "127.0.0.1:" + std::to_string(link.port);
    const std::string id = "11111111-2222-3333-4444-555555555555";
    std::vector<Case> cs = {
        {"V2RAY tcp", "ajk://" + id + "@" + at + "?type=v2ray&proto=vless&net=tcp&security=none&path=%2Fv"},
        {"V2RAY ws", "ajk://" + id + "@" + at + "?type=v2ray&proto=vless&net=ws&security=none&path=%2Fv"},
        {"V2RAY httpupgrade", "ajk://" + id + "@" + at + "?type=v2ray&proto=vless&net=httpupgrade&security=none&path=%2Fv"},
        {"AJK ws", "ajk://test-secret@" + at + "?type=ws&security=none&path=%2Fajk"},
        {"AJK httpupgrade", "ajk://test-secret@" + at + "?type=httpupgrade&security=none&path=%2Fajk"},
        {"AJK xhttp", "ajk://test-secret@" + at + "?type=xhttp&security=none&path=%2Fajkx"},
    };
    printf("%-20s %14s   %s\n", "80 ms link", "first byte", "game: mean / p95 / worst   answered");
    for (auto& c : cs) {
        auto cl = std::make_shared<ajk::Client>(ajk::Profile::parse(c.link));
        auto lp = std::make_shared<ajk::LocalProxy>(); std::string err;
        if (!lp->start(cl, 0, err)) { printf("start: %s\n", err.c_str()); return 1; }
        READY(cl);
        sleepMs(900);
        double sum = 0; int n = 0;
        for (int i = 0; i < 5; i++) { double ms = firstByte(lp->port()); if (ms < 0) { bad++; continue; } sum += ms; n++; sleepMs(500); }
        Game g = play(lp->port(), 240);
        const double fb = n ? sum / n : -1;
        printf("%-20s %11.0f ms   %5.0f / %4.0f / %4.0f ms   %d/%d\n", c.name, fb, g.mean, g.p95, g.worst, g.answered, g.sent);
        fflush(stdout);
        if (g.answered < g.sent * 95 / 100) bad++;
        if (strict && fb > 130) { printf("  no ready connection used\n"); bad++; }
        lp->stop();
    }
    return bad ? 1 : 0;
}
