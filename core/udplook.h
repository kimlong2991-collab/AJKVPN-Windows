// What the UDP packets look like on the way (Android: Look.java, QuicHello.java; iOS: udplook.go; rpanel: src/ajk/udplook.rs, same
// numbers). Some networks look at the first few packets of a UDP connection and then stop it when they do not know the protocol. Each look
// puts a small, valid header of a well-known one in front; what is inside stays as it is, encrypted. 0 = none.
#pragma once
#include "crypto.h"
#include <chrono>
#include <memory>

namespace ajk {
namespace udp {

enum { LOOK_NONE, LOOK_QUIC, LOOK_RTP, LOOK_DTLS, LOOK_TURN, LOOK_COUNT };
extern const char* const LOOK_NAME[LOOK_COUNT];

// One way: its numbers in the headers. Guarded by the link's lock, except look.
struct LookPath {
    explicit LookPath(int look);
    const int look;
    bool greeted = false;                     // its first packets, which carry nothing of ours, were sent
    int heard = 0;                            // came in on it
    Bytes hello() const;                      // the packet a connection of this kind begins with
    Bytes wrap(const Bytes& d);
private:
    uint8_t id_[8]; uint32_t seq_, ts_; std::chrono::steady_clock::time_point t0_;
};
using LookPathP = std::shared_ptr<LookPath>;

long lookStrip(int look, const uint8_t* b, size_t n);        // where our packet begins in one from the server, -1 = it carries none
Bytes quicHello(const uint8_t dcid[8]);

}  // namespace udp
}  // namespace ajk
