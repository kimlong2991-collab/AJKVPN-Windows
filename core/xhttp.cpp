// XHTTP transport client. Wire format matches ajk/transport.py (XHTTPClientStream):
//   downlink  GET  <path>/<sid>          -> one chunked 200 response that carries the server -> client bytes
//   uplink    POST <path>/<sid>/<seq>    -> numbered bodies, each answered 200. The server puts them in order by their number, so
//             several connections work together: one alone carries one POST per round trip, and a game's packets waited for that
// <sid> = 16 hex chars chosen by the client. Optional TLS (security=tls). No proxy/payload (WS + None only).
#include "net.h"
#include "stream.h"
#include "crypto.h"
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <mutex>
#include <thread>
#include <vector>

namespace ajk {
namespace {

const size_t MAX_BUF = 1 << 20;          // downlink backpressure
const size_t MAX_BATCH = 262144;         // uplink: small writes are merged up to this size
const size_t MAX_QUEUE = 32;             // uplink: writes waiting for the POST loops
const int UP_GAME = 4, UP_BULK = 3;      // upload connections: all at once for a game, more only for a real upload (a photo, a video)
const size_t WIDE_AT = 24 << 10;

// Small read buffer so chunk framing is not read one byte at a time (important with TLS).
class BufReader {
public:
    explicit BufReader(SockPtr s) : s_(std::move(s)), buf_(65536) {}
    int readByte() {
        if (pos_ == len_ && !fill()) return -1;
        return buf_[pos_++];
    }
    bool readN(uint8_t* out, size_t n) {
        while (n) {
            if (pos_ == len_ && !fill()) return false;
            size_t k = std::min(n, len_ - pos_);
            memcpy(out, buf_.data() + pos_, k); pos_ += k; out += k; n -= k;
        }
        return true;
    }
    bool readLine(std::string& line) {      // up to CRLF, without it
        line.clear();
        while (true) {
            int c = readByte();
            if (c < 0) return false;
            if (c == '\n') return true;
            if (c != '\r') line.push_back((char)c);
            if (line.size() > 4096) return false;
        }
    }
    // body bytes for a response with Content-Length n (or nothing)
    bool skip(size_t n) { uint8_t t[1024]; while (n) { size_t k = std::min(n, sizeof t); if (!readN(t, k)) return false; n -= k; } return true; }
private:
    bool fill() { long r = s_->read(buf_.data(), buf_.size()); if (r <= 0) return false; pos_ = 0; len_ = (size_t)r; return true; }
    SockPtr s_; Bytes buf_; size_t pos_ = 0, len_ = 0;
};

std::string hexId() {
    uint8_t b[8]; randomBytes(b, 8);
    static const char* H = "0123456789abcdef"; std::string s;
    for (uint8_t c : b) { s += H[c >> 4]; s += H[c & 15]; }
    return s;
}

class XhttpStream : public IStream {
public:
    explicit XhttpStream(const Profile& p) : p_(p), sid_(hexId()) {
        base_ = p_.path;
        while (!base_.empty() && base_.back() == '/') base_.pop_back();
        host_ = p_.hostHeader();
        down_ = std::thread([this] { downLoop(); });
        std::lock_guard<std::mutex> lk(mu_);
        widen(1);
    }
    ~XhttpStream() override {
        close();
        if (down_.joinable()) down_.join();
        for (auto& t : ups_) if (t.joinable()) t.join();             // none is started after close()
    }

    bool readExact(uint8_t* b, size_t n) override {
        std::unique_lock<std::mutex> lk(mu_);
        while (buf_.size() - off_ < n) {
            if (eof_ || closed_) break;
            cv_.wait(lk);
        }
        if (buf_.size() - off_ < n) {
            if (!err_.empty() && !closed_) throw IoError(err_);
            return false;
        }
        memcpy(b, buf_.data() + off_, n); off_ += n;
        if (off_ == buf_.size()) { buf_.clear(); off_ = 0; }
        else if (off_ > (1u << 20)) { buf_.erase(buf_.begin(), buf_.begin() + (long)off_); off_ = 0; }
        room_.notify_all();
        return true;
    }

    void write(const uint8_t* d, size_t n) override {
        if (!n) return;
        std::unique_lock<std::mutex> lk(mu_);
        while (upq_.size() >= MAX_QUEUE && !closed_ && !(eof_ && !err_.empty())) room_.wait(lk);
        if (closed_ || (eof_ && !err_.empty())) throw IoError(err_.empty() ? "connection closed" : err_);
        upq_.emplace_back(d, d + n);
        if (upBytes_ < WIDE_AT && (upBytes_ += n) >= WIDE_AT) widen(UP_BULK);
        cv_.notify_all();
    }
    bool alive() override {
        { std::lock_guard<std::mutex> lk(mu_); if (eof_ || closeReq_) return false; }
        std::lock_guard<std::mutex> lk(sockMu_);
        if (downSock_ && !downSock_->alive()) return false;
        for (auto& s : upSocks_) if (!s->alive()) return false;
        return true;
    }
    void lowLatency() override {
        { std::lock_guard<std::mutex> lk(mu_); low_ = true; widen(UP_GAME); }
        std::lock_guard<std::mutex> lk(sockMu_);
        if (downSock_) downSock_->lowLatency();
        for (auto& s : upSocks_) s->lowLatency();
    }

    void close() override {
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (closeReq_) return;
            closeReq_ = true;
            upq_.emplace_back();                 // empty entry = "flush, then stop"
            cv_.notify_all();
        }
        // let the uplink flush what is pending (3 s at most), then cut everything
        {
            std::unique_lock<std::mutex> lk(mu_);
            cv_.wait_for(lk, std::chrono::seconds(3), [this] { return upLive_ == 0; });
            closed_ = true;
            cv_.notify_all(); room_.notify_all();
        }
        SockPtr a; std::vector<SockPtr> b;
        { std::lock_guard<std::mutex> lk(sockMu_); a = downSock_; b = upSocks_; }
        if (a) a->close();
        for (auto& x : b) x->close();
    }

private:
    Profile p_;
    std::string sid_, base_, host_;
    std::thread down_; std::vector<std::thread> ups_;
    std::mutex mu_, sockMu_;
    std::condition_variable cv_, room_;
    Bytes buf_; size_t off_ = 0;
    std::deque<Bytes> upq_;
    bool eof_ = false, closeReq_ = false, upClosing_ = false;
    std::atomic<bool> low_{false};
    std::chrono::steady_clock::time_point lastPost_{};
    int upLive_ = 0; size_t upBytes_ = 0; unsigned long long upSeq_ = 0;
    std::atomic<bool> closed_{false};
    std::string err_;
    SockPtr downSock_; std::vector<SockPtr> upSocks_;

    void widen(int n) {                          // caller holds mu_
        while ((int)ups_.size() < n && !closeReq_ && !eof_) { const bool first = ups_.empty(); upLive_++; ups_.emplace_back([this, first] { upLoop(first); }); }
    }

    void fail(const std::string& why) {
        std::lock_guard<std::mutex> lk(mu_);
        if (err_.empty() && !closed_) err_ = why;
        eof_ = true;
        cv_.notify_all(); room_.notify_all();
    }

    SockPtr dial(bool down, std::string& err) {
        SockPtr raw = tcpConnect(p_.address, p_.port, 10000, err);
        if (!raw) return nullptr;
        SockPtr s = raw;
        if (p_.isTls()) { s = tlsWrap(raw, p_.serverName(), p_.insecure, err); if (!s) return nullptr; }
        std::lock_guard<std::mutex> lk(sockMu_);
        if (closed_) { s->close(); err = "closed"; return nullptr; }
        if (down) downSock_ = s; else upSocks_.push_back(s);
        if (low_) s->lowLatency();
        return s;
    }

    void downLoop() {
        try {
            std::string err;
            SockPtr s = dial(true, err);
            if (!s) { fail(err.empty() ? "XHTTP: cannot connect" : err); return; }
            std::string req = "GET " + base_ + "/" + sid_ + " HTTP/1.1\r\nHost: " + host_ +
                              "\r\nAccept: */*\r\nUser-Agent: Mozilla/5.0\r\nCache-Control: no-store\r\n\r\n";
            if (!s->writeAll((const uint8_t*)req.data(), req.size())) { fail("XHTTP downlink: connection closed"); return; }
            s->setReadTimeout(15000);
            std::string head;
            if (!readHttpHead(*s, head)) { fail("XHTTP downlink: server closed the connection (wrong path, or not an AJK XHTTP inbound?)"); return; }
            s->setReadTimeout(0);
            if (httpStatusLine(head).find(" 200") == std::string::npos) { fail("XHTTP downlink refused: " + httpStatusLine(head)); return; }
            BufReader r(s);
            std::string line;
            while (true) {
                if (!r.readLine(line)) break;
                size_t semi = line.find(';'); if (semi != std::string::npos) line.resize(semi);
                unsigned long size = 0;
                try { size = std::stoul(line, nullptr, 16); } catch (...) { fail("XHTTP downlink: bad chunk size"); return; }
                if (size == 0) break;
                Bytes data(size);
                uint8_t crlf[2];
                if (!r.readN(data.data(), size) || !r.readN(crlf, 2)) break;
                std::unique_lock<std::mutex> lk(mu_);
                buf_.insert(buf_.end(), data.begin(), data.end());
                cv_.notify_all();
                while (buf_.size() - off_ > MAX_BUF && !closed_) room_.wait(lk);
                if (closed_) break;
            }
        } catch (const std::exception& e) { fail(e.what()); return; }
        std::lock_guard<std::mutex> lk(mu_);
        eof_ = true; cv_.notify_all(); room_.notify_all();
    }

    // The next POST: everything that waits (up to 256 KB), and its number. false = closing.
    bool nextPost(Bytes& data, unsigned long long& seq) {
        std::unique_lock<std::mutex> lk(mu_);
        cv_.wait(lk, [this] { return !upq_.empty() || closed_ || upClosing_; });
        // "connect to X" and the app's first bytes come a moment after each other: together in one POST they save a round trip
        if (!low_ && !upClosing_ && upq_.size() == 1 && !upq_.front().empty() && upq_.front().size() < 512 && std::chrono::steady_clock::now() - lastPost_ > std::chrono::milliseconds(50)) {
            cv_.wait_for(lk, std::chrono::milliseconds(5), [this] { return upq_.size() != 1 || upClosing_; });
            cv_.wait(lk, [this] { return !upq_.empty() || closed_ || upClosing_; });
        }
        if (upClosing_ || upq_.empty()) return false;
        lastPost_ = std::chrono::steady_clock::now();
        data = std::move(upq_.front()); upq_.pop_front();
        if (data.empty()) { upClosing_ = true; cv_.notify_all(); return false; }       // close marker
        while (!upq_.empty() && !upq_.front().empty() && data.size() + upq_.front().size() <= MAX_BATCH) {
            data.insert(data.end(), upq_.front().begin(), upq_.front().end()); upq_.pop_front();
        }
        seq = upSeq_++;
        room_.notify_all();
        return true;
    }

    void upLoop(bool first) {
        try {
            std::string err;
            SockPtr s = dial(false, err);
            if (!s && first) fail(err.empty() ? "XHTTP: cannot connect" : err);        // an extra one that did not open: the others carry on
            auto r = s ? std::make_unique<BufReader>(s) : nullptr;
            bool lastOne = false;                                    // the server ends this connection after its answer
            // nginx / a CDN closes a connection after N requests (nginx: 1000) and a game needs that many in a few minutes, or after
            // some idle time: go on over a new connection, the session id in the path keeps the tunnel (and the game's UDP port) the same
            auto redial = [&]() -> bool {
                s->close();
                { std::lock_guard<std::mutex> lk(sockMu_); for (size_t i = 0; i < upSocks_.size(); i++) if (upSocks_[i] == s) { upSocks_.erase(upSocks_.begin() + (long)i); break; } }
                s = dial(false, err);
                if (!s) return false;
                r = std::make_unique<BufReader>(s); lastOne = false;
                return true;
            };
            Bytes data; unsigned long long seq = 0;
            while (s && nextPost(data, seq)) {
                std::string head = "POST " + base_ + "/" + sid_ + "/" + std::to_string(seq) + " HTTP/1.1\r\nHost: " + host_ +
                                   "\r\nContent-Type: application/octet-stream\r\nContent-Length: " + std::to_string(data.size()) + "\r\n\r\n";
                Bytes req(head.begin(), head.end()); req.insert(req.end(), data.begin(), data.end());
                if ((lastOne || !s->alive()) && !redial()) { fail(err.empty() ? "XHTTP uplink: connection closed" : err); break; }
                if (!s->writeAll(req.data(), req.size())) { fail("XHTTP uplink: connection closed"); break; }
                // answer: status line + headers (read with a 20 s patience: a dead path hung for a minute), then drop the body
                std::string line, status; long clen = 0; bool top = true, ok = true;
                s->setReadTimeout(20000);
                while (true) {
                    if (!r->readLine(line)) { ok = false; break; }
                    if (top) { status = line; top = false; continue; }
                    if (line.empty()) break;
                    std::string low = line; for (auto& c : low) c = (char)tolower((unsigned char)c);
                    if (low.compare(0, 15, "content-length:") == 0) clen = atol(line.c_str() + 15);
                    if (low.compare(0, 11, "connection:") == 0 && low.find("close") != std::string::npos) lastOne = true;
                }
                s->setReadTimeout(0);
                if (!ok) { fail("XHTTP uplink: server did not answer"); break; }
                if (status.find(" 200") == std::string::npos) { fail("XHTTP uplink refused: " + status); break; }
                if (clen > 0 && !r->skip((size_t)clen)) { fail("XHTTP uplink: connection closed"); break; }
            }
        } catch (const std::exception& e) { fail(e.what()); }
        std::lock_guard<std::mutex> lk(mu_); upLive_--; cv_.notify_all();
    }
};

}  // namespace

StreamPtr openXhttp(const Profile& p) { return std::make_shared<XhttpStream>(p); }

}  // namespace ajk

namespace ajk {
namespace {
class UpgradeStream : public IStream {
public:
    explicit UpgradeStream(SockPtr s) : s_(std::move(s)) {}
    bool readExact(uint8_t* b, size_t n) override { return s_->readFully(b, n); }
    void write(const uint8_t* d, size_t n) override {
        std::lock_guard<std::mutex> l(m_);
        if (!s_->writeAll(d, n)) throw IoError("httpupgrade closed");
    }
    void close() override { s_->close(); }
    bool alive() override { return s_->alive(); }
    void lowLatency() override { s_->lowLatency(); }
private:
    SockPtr s_; std::mutex m_;
};
}  // namespace

std::shared_ptr<ISock> upgradeSock(const Profile& p) {
    std::string err;
    SockPtr s = tcpConnect(p.address, p.port, 15000, err);
    if (s && p.isTls()) s = tlsWrap(s, p.serverName(), p.insecure, err);
    if (!s) throw IoError(err);
    std::string path = p.path.empty() || p.path[0] != '/' ? "/" + p.path : p.path;
    std::string req = "GET " + path + " HTTP/1.1\r\nHost: " + p.hostHeader() +
        "\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nUser-Agent: Mozilla/5.0\r\n\r\n";
    std::string head;
    s->setReadTimeout(15000);
    if (!s->writeAll((const uint8_t*)req.data(), req.size()) || !readHttpHead(*s, head)) throw IoError("httpupgrade: no answer");
    std::string status = httpStatusLine(head);
    if (status.find(" 101") == std::string::npos) throw IoError("httpupgrade refused: " + status);
    s->setReadTimeout(0);
    return s;
}
StreamPtr openHttpUpgrade(const Profile& p) { return std::make_shared<UpgradeStream>(upgradeSock(p)); }
}  // namespace ajk
