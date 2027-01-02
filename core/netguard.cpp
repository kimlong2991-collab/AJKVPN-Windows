#include "netguard.h"
#include <algorithm>
#include <chrono>
#include <thread>

namespace ajk {
namespace {
using Clock = std::chrono::steady_clock;
int64_t nowMs() { return std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch()).count(); }
const int TICK = 2000, STALL = 6000, CALM = 20000;        // STALL: asked, and nothing came back for this long. CALM: all was fine, the next suspicion waits
const int SPARE = 3, SPARE_CALM = 8000;                   // see loop()
const int WAITS[] = {300, 700, 1500, 2500, 4000, 5000};
}  // namespace

void NetGuard::start() { auto self = shared_from_this(); std::thread([self] { self->loop(); }).detach(); }
void NetGuard::stop() { { std::lock_guard<std::mutex> l(m_); over_ = wake_ = true; } cv_.notify_all(); }
void NetGuard::change() { { std::lock_guard<std::mutex> l(m_); changed_ = wake_ = true; } cv_.notify_all(); }
void NetGuard::poke() { { std::lock_guard<std::mutex> l(m_); poked_ = wake_ = true; } cv_.notify_all(); }
bool NetGuard::takeChange() { std::lock_guard<std::mutex> l(m_); const bool c = changed_; changed_ = false; return c; }
void NetGuard::pause(int ms) {
    std::unique_lock<std::mutex> l(m_);
    cv_.wait_for(l, std::chrono::milliseconds(ms), [&] { return over_ || wake_; });
    wake_ = false;
}

void NetGuard::loop() {
    int64_t lastUp = -1, lastDown = -1, since = 0, calm = 0; int spared = 0;
    while (alive()) {
        pause(TICK);
        if (!alive()) return;
        bool poked; { std::lock_guard<std::mutex> l(m_); poked = poked_; poked_ = false; }
        if (takeChange()) { recover(false); lastUp = -1; since = calm = 0; spared = 0; continue; }
        const int64_t u = up(), d = down(), now = nowMs();
        if (lastUp < 0 || d != lastDown) since = 0;
        else if (!since && u > lastUp) since = now;                          // something was asked and nothing has come back since
        lastUp = u; lastDown = d;
        const bool stalled = since && now - since >= STALL;
        if (busy() || (now < calm && !poked) || !(poked || stalled || failing())) continue;
        since = 0;
        if (online() && !check(CHECK_MS) && alive()) {
            // The question was not answered but the apps' own connections still receive: a game or a download goes on. Cutting everything would
            // end it. Looked at again soon; only when that stays so the connections are made new.
            if (down() > d && spared < SPARE && !changed()) { spared++; lastUp = -1; calm = nowMs() + SPARE_CALM; continue; }
            spared = 0; recover(true); lastUp = -1; calm = 0;
        } else spared = 0, calm = nowMs() + CALM;                                          // a dead website is not the VPN
    }
}

void NetGuard::recover(bool failedBefore) {
    recovering_ = true;
    int64_t last = 0, got = 0;
    auto again = [&] { reset(); last = nowMs(); got = down(); };
    again();
    int tries = 0, off = 0;
    while (alive()) {
        if (changed()) {                                                     // several events belong to one change: a moment for them, then once for all
            const int64_t rest = 700 - (nowMs() - last);
            if (rest > 0) std::this_thread::sleep_for(std::chrono::milliseconds(rest));
            takeChange(); again(); tries = 0;
        }
        if (!online() && ++off % 8) { pause(1000); continue; }               // nothing to try; now and then anyway, Windows' own view can be wrong
        // The first tries are short: one that began before the network was ready can only hang.
        const int64_t t0 = nowMs();
        const bool ok = check(std::min(CHECK_MS, 3000 + tries * 1000));
        const bool hung = nowMs() - t0 > 2000;
        if (changed() || !alive()) continue;
        if (ok || down() > got) break;                                       // apps receive through it: fine too, they are not cut again
        tries++;
        if (tries >= (failedBefore ? 2 : 3) && online()) dead();
        pause(WAITS[std::min(tries, 6) - 1]);
        if (changed()) continue;
        if (down() > got) break;
        if (tries % 2 == 0 || hung) again();
    }
    recovering_ = false;
}

}  // namespace ajk
