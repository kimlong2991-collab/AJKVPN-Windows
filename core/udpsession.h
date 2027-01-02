// The engine of the "UDP" server type (Android: UdpSession.java, iOS: gocore/udpsession.go, rpanel: src/ajk/udpcore.rs; change all
// together). One encrypted UDP session carries all connections of the PC as reliable streams (a lost packet only holds up its own stream)
// and game / call UDP as datagrams that are sent at once and never wait behind a download.
//
// No sockets, no threads, no clock in here: UdpLink (udplink.cpp) owns them, holds its lock around every call and passes the time in
// microseconds.
//
// Packet: mask( cid[8] pn[4] ) | AEAD( frames ). Every byte on the wire looks random.
#pragma once
#include "crypto.h"
#include <algorithm>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

namespace ajk {
namespace udp {

constexpr int HDR = 12, TAG = 16, OVERHEAD = HDR + TAG;
constexpr int BASE = 1200;                    // UDP payload that passes every network; larger ones are tried first
constexpr int SMALL = 1000;                   // when even packets of BASE do not get through
constexpr int64_t PN_MAX = 0xF0000000LL, PN_INIT = 0xFFFFFFFFLL, PN_RESET = 0xFFFFFFFELL, PN_ACCEPT = 0xFFFFFFFDLL, PN_REFUSE = 0xFFFFFFFCLL;
constexpr int64_t NEVER = INT64_MAX;

// Learns which server ports get through.
struct PortWatch { virtual ~PortWatch() {} virtual void result(int way, bool arrived) = 0; };

struct Config {
    int maxPayload = 1372;
    int64_t firstWindow = 2 << 20;            // what the server may send ahead on a new connection (told at login)
    int64_t window = 12 << 20;                // ... at most, once the connection has shown that it needs it
    int64_t peerWindow = 1 << 20, sessionCap = 40 << 20;
    int64_t rate = 0;                         // bytes per second, 0 = only the automatic control
    int64_t idleUs = 3000000, rttUs = 100000;
    PortWatch* ports = nullptr;
};

struct Item { int8_t kind; bool fin; uint32_t id; int32_t len; int64_t off; };        // what a packet carried
struct Sent {
    int64_t time = 0, delivered = 0, deliveredAt = 0, firstAt = 0, ackUpto = 0;
    int size = 0, way = 0; int8_t state = 0; bool appLimited = false;
    std::vector<Item> items;
};
struct Range { int64_t a, b; };

// One TCP connection of an app.
struct Stream {
    uint32_t id = 0;
    std::vector<uint8_t> ring; size_t head = 0, n = 0;        // out: the bytes base .. base + n
    int64_t base = 0, next = 0, peerMax = 0;
    std::map<int64_t, int64_t> acked; std::deque<Range> lost;
    bool fin = false, finSent = false, finAcked = false, queued = false;
    int64_t hot = 0;
    std::map<int64_t, Bytes> seg; std::deque<Bytes> ready;    // in: out of order / in order
    int64_t inNext = 0, read = 0, given = 0, win = 0, end = -1;
    bool eofRead = false, maxQueued = false, dead = false;
    std::condition_variable cv;                               // something to read, room to write, or the end
    int64_t endOff() const { return base + (int64_t)n; }
    bool wants() const { return !lost.empty() || next < std::min(endOff(), peerMax) || (fin && !finSent && next == endOff()); }
    void put(const uint8_t* d, size_t k);
    void copyOut(size_t from, uint8_t* to, size_t k) const;
    void drop(size_t k);
    bool has(int64_t a, int64_t b) const;
};
using StreamP = std::shared_ptr<Stream>;

// One UDP flow of an app (app port -> one destination).
struct Flow {
    uint32_t id = 0; std::string host; int port = 0;
    int seq = 0, last = 0; bool known = false, any = false, closed = false; uint64_t bits = 0;
    struct Frag { int seq; std::vector<Bytes> parts; std::vector<bool> have; };
    std::deque<Frag> frags; std::deque<Bytes> in; size_t inBytes = 0;
    std::condition_variable cv;
    bool take(Bytes& d) { if (in.empty()) return false; d = std::move(in.front()); in.pop_front(); inBytes -= d.size(); return true; }
};
using FlowP = std::shared_ptr<Flow>;

class Session {
public:
    enum { WAIT, GOT, END, GONE };
    Session(const Config& cfg, int64_t now, const Bytes& cid, const Bytes& maskKey, const Bytes& txKey);

    // b = the packet's decrypted content (done by the receiving threads, outside the lock). False = seen before.
    bool onPacket(int64_t now, int64_t pn, const uint8_t* b, size_t n);
    Bytes poll(int64_t now);                  // the next packet to send, empty = none; then sleep until nextTimeout
    int64_t nextTimeout(int64_t now) const;
    void end(int reason);                     // over now; whoever waits is woken

    StreamP openStream();
    long write(int64_t now, Stream& s, const uint8_t* d, size_t n);     // bytes taken, 0 = full: wait, -1 = gone
    void finish(const StreamP& s) { s->fin = true; queue(s); }
    int read(Stream& s, size_t most, Bytes& out);
    void closeStream(const StreamP& s);
    FlowP openFlow(const std::string& host, int port);
    void sendDgram(int64_t now, const FlowP& f, const uint8_t* d, size_t n);
    void closeFlow(const FlowP& f);

    Bytes way(int64_t now);                   // nothing but one more way for the server to answer on
    Bytes probe(int64_t now, int size);       // asks for an answer of the same size on the same way
    Bytes note(int64_t now, const std::string& text);                   // a line for the server's log
    Bytes test(int64_t now);                  // a small packet for a port that is not in use yet
    void sentTo(int way) { if (sentN_) sentAt(sentN_ - 1).way = way; }

    int64_t silentFor(int64_t now) const { return silentSince_ == NEVER ? 0 : now - silentSince_; }
    void ask(int n = 2) { ptoCount_ = 0; probes_ = std::max(probes_, n); }       // other ports are used from now on: ask again at once
    void close(int reason) { if (dead < 0) closing_ = reason; }
    void moved(int64_t now);                  // another network: nothing learned on the old path is true any more, but every stream goes on

    bool knows = false, shortAcks = false;    // the server knows F_TEST / F_HOP, F_ACKS
    int hopAsked = -1;                        // what the server asks for: only so many packets down on one way (0 = no limit seen); -1 = nothing new
    int hop = 0;                              // every packet of ours takes a new way and the server may answer so many times there. 0 = no, 255 = never
    bool kept = false;                        // a keep-alive is due: the link sends some on the other ways too
    int pool = -1;                            // unused ways the server had left when it sent its last packet, -1 = already looked at
    bool gave = false, asks = false;          // the last packet in / one of the packets out had something for an app in it
    int dead = -1; bool silentEnd = false;
    int64_t srtt, minRtt, lastRx;
    // for tests
    int64_t held = 0, extra = 0, queuedOut = 0;
    size_t streams() const { return streams_.size(); }
    size_t flows() const { return flows_.size(); }

private:
    enum { I_DATA, I_MAX, I_RESET, I_ADDR, I_DCLOSE, I_PROBE, I_TEST };
    enum { S_FLY, S_ACKED, S_LOST, S_QUIET };
    enum { STARTUP, DRAIN, CRUISE, PROBE_RTT };
    struct Dout { FlowP f; int seq, idx, cnt; Bytes d; };
    struct Again { int64_t due; Dout o; };
    struct Bw { int64_t round, rate, at; };

    Config cfg_; Bytes cid_; uint32_t mask_[8]; ChaCha20Poly1305 tx_;
    std::vector<Range> ranges_;               // packets in {hi, lo}, newest first
    int64_t floor_ = 0, largestAt_, ackDue_ = NEVER; int pending_ = 0, acksAlone_ = 0; bool heard_ = false;
    int64_t pn_ = 1, sentBase_ = 1; std::vector<Sent> sent_; size_t sentHead_ = 0; int sentN_ = 0;
    int64_t inflight_ = 0, largestAcked_ = 0, lossAt_ = NEVER, lastEl_, silentSince_ = NEVER; int ptoCount_ = 0, probes_ = 0; bool ping_ = false;
    std::deque<Item> ctrl_; int closing_ = -1;
    int64_t rttvar_, latest_, minRttAt_, reorder_ = 2000, low_, lowBefore_, lowAt_;
    double avg_ = 0, loss_ = 0; int mode_ = STARTUP;
    int64_t delivered_ = 0, deliveredAt_, firstAt_, appLimit_ = 0, round_ = 0, roundEnd_ = 0, fullBw_ = 0, roundRtt_ = NEVER, cycleAt_, probeRttEnd_ = 0, pace_ = 0;
    int fullN_ = 0, cycle_ = 2; std::deque<Bw> bw_;
    int64_t gameUntil_ = 0, gameT_; int gameN_ = 0;
    int mss_, step_ = 0, stepFail_ = 0, bigLost_ = 0; int64_t stepAt_, bigOk_ = 0; bool stepOut_ = false;
    std::unordered_map<uint32_t, StreamP> streams_; std::unordered_map<uint32_t, FlowP> flows_;
    uint32_t nextId_ = 1, nextFlow_ = 1; std::deque<StreamP> hotQ_, bulkQ_; std::vector<uint32_t> starved_;
    std::deque<Dout> dq_; std::deque<Again> again_;
    Bytes out_;                               // the packet being made

    void noteIn(int64_t pn);
    int64_t frames(int64_t now, const uint8_t* b, size_t n);
    void onAck(int64_t now, int64_t delay, const uint8_t* rs, size_t n);
    int64_t maxBw() const { return bw_.empty() ? 0 : bw_.front().rate; }
    int64_t speed(int64_t now) const { return careful(now) ? std::min(maxBw(), (int64_t)(avg_ * 1.1)) : maxBw(); }
    int64_t bdp() const { return (int64_t)((double)maxBw() * (double)minRtt / 1e6); }
    int64_t jumps(int64_t now) const;
    void control(int64_t now, bool newRound, bool app);
    bool gaming(int64_t now) const { return now < gameUntil_; }
    bool careful(int64_t now) const { return gaming(now) && std::min(low_, lowBefore_) > minRtt + 6000; }
    int64_t rate(int64_t now) const;
    int64_t cwnd(int64_t now) const;
    void detect(int64_t now);
    void shrink(int64_t now, int to);
    void lose(int64_t now, Sent& p, bool count);
    void itemAcked(int64_t now, const Item& it);
    Sent& sentAt(int i) { return sent_[(sentHead_ + (size_t)i) & (sent_.size() - 1)]; }
    StreamP find(uint32_t id) const { auto i = streams_.find(id); return i == streams_.end() ? nullptr : i->second; }
    void forget(const StreamP& s);
    void reap(const StreamP& s) { if (s->finAcked && s->eofRead && s->n == 0) forget(s); }
    void onData(uint32_t id, int64_t off, const uint8_t* d, size_t n, bool fin);
    void grant(Stream& s);
    void queue(const StreamP& s);
    void game(int64_t now, size_t n);
    long onDgram(int64_t now, const uint8_t* b, size_t n);
    void p8(int v) { out_.push_back((uint8_t)v); }
    void p16(int v) { p8(v >> 8); p8(v); }
    void p32(uint32_t v) { p16((int)(v >> 16)); p16((int)(v & 0xffff)); }
    void p64(int64_t v) { p32((uint32_t)((uint64_t)v >> 32)); p32((uint32_t)v); }
    void var(uint64_t v) { while (v >= 0x80) { out_.push_back((uint8_t)(v | 0x80)); v >>= 7; } out_.push_back((uint8_t)v); }
    int at() const { return HDR + (int)out_.size(); }
    bool spraying() const { return hop > 0 && hop < 255; }
    int64_t putAck(int64_t now);
    bool putStream(int limit, std::vector<Item>& items);
    Bytes probeSize(int64_t now);
    Bytes seal(int64_t now, std::vector<Item>&& items, bool eliciting, int64_t upto);
    int64_t pto() const { return std::min<int64_t>(2000000, (srtt + std::max<int64_t>(5000, 4 * rttvar_) + 25000) << std::min(6, ptoCount_)); }
    int64_t keepUs() const { return spraying() ? 10000000 : 20000000; }
    // While apps have connections open the session outlives a dead spot (the server keeps it for 30 s). A new login gives every app another
    // address at the server, and a game server that sees a stranger drops the player: "no internet", reconnect. The link changes sockets and
    // ports meanwhile (Link::anew), just like a new login would.
    static constexpr int64_t KEEP_US = 18000000;
    int64_t patience() const { const int64_t p = std::max(cfg_.idleUs, std::min<int64_t>(8000000, 4 * srtt)); return streams_.empty() && flows_.empty() ? p : std::max(p, KEEP_US); }
    void timers(int64_t now);
};

Bytes header(const Bytes& cid, int64_t pn, size_t room);
void maskKey(const Bytes& key, uint32_t out[8]);
// Hides / shows the first 12 bytes of a packet with a pad that depends on its last 16 bytes.
void mask(const uint32_t key[8], uint8_t* p, size_t n);

inline int r16(const uint8_t* b) { return b[0] << 8 | b[1]; }
inline uint32_t r32(const uint8_t* b) { return (uint32_t)b[0] << 24 | (uint32_t)b[1] << 16 | (uint32_t)b[2] << 8 | b[3]; }
inline int64_t r64(const uint8_t* b) { return (int64_t)((uint64_t)r32(b) << 32 | r32(b + 4)); }

}  // namespace udp
}  // namespace ajk
