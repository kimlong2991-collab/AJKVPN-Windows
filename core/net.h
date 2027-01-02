// Blocking socket layer (Winsock / BSD sockets) with optional TLS (OpenSSL). Thread-safe per direction.
#pragma once
#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace ajk {

class ISock {
public:
    virtual ~ISock() {}
    // >0 bytes read, 0 = EOF, <0 = error / timeout
    virtual long read(uint8_t* buf, size_t n) = 0;
    virtual bool writeAll(const uint8_t* buf, size_t n) = 0;
    virtual void shutdownWrite() = 0;
    virtual void close() = 0;                 // safe from any thread; wakes blocked readers
    virtual void setReadTimeout(int ms) = 0;  // 0 = none
    virtual bool alive() { return true; }     // false: the peer has closed this idle connection already (nothing is read)
    virtual void lowLatency() {}              // it carries a game / a call: small send buffer, a dead path is given up in seconds
    // read exactly n bytes
    bool readFully(uint8_t* buf, size_t n);
};
using SockPtr = std::shared_ptr<ISock>;

// All resolved addresses are tried, IPv4 first. Result is cached for 10 minutes.
SockPtr tcpConnect(const std::string& host, int port, int timeoutMs, std::string& err);
// IPv4 addresses of a host name (cached like tcpConnect does); empty + err when it does not resolve.
std::vector<std::string> resolveV4(const std::string& host, std::string& err);
// Asked when the PC's own DNS gives no usable IPv4 address ("ip" or "ip:port"; first over UDP, then the well-known ones over HTTPS). For tests.
void setSpareDns(const std::vector<std::string>& servers, bool https);
// The calling thread carries packets: a PC that is busy with a game must not delay them (Windows: one step above normal).
void netThread();
// Fixes the addresses a name resolves to: no DNS lookup, no expiry. TUN mode pins the server (and proxy / resolver) so the
// tunnel's own sockets never depend on DNS that itself runs through the tunnel, and always go to the addresses that bypass it.
void pinHost(const std::string& host, const std::vector<std::string>& ips);
void unpinHost(const std::string& host);
bool isPinned(const std::string& host);
// Another network: every connection to these hosts is ended now, also one that is still being opened (its socket belongs to the old
// network and would only fail after a long time), and their addresses are looked up again. Other connections are left alone.
void dropConnections(const std::vector<std::string>& hosts);
int openConnections(const std::string& host);
// While TUN mode is on, every new connection of this program would go into the tunnel, also a test of another server.
// Connections to this host leave through the given network adapter instead (Windows: IP_UNICAST_IF). ifIndex 0 = normal again.
void routeHostVia(const std::string& host, unsigned ifIndex);
// TLS over a socket made by tcpConnect. Returns nullptr (and err) on failure; the raw socket is closed then.
// tls12only: no TLS 1.3 (Cloudflare WARP's sign-up API refuses it).
SockPtr tlsWrap(SockPtr raw, const std::string& sni, bool insecure, std::string& err, bool h2 = false, bool tls12only = false);
bool tlsAvailable();
bool ajkPton6(const char* s, uint8_t* out);   // IPv6 literal -> 16 bytes

// Connected UDP socket (AJKDNS / AJKDNS2). Thread-safe: one thread may send while another receives.
class UdpSock {
public:
    ~UdpSock();
    // Resolves host (IPv4 first) and connects; nullptr + err on failure. Buffers are enlarged for high packet rates.
    static std::shared_ptr<UdpSock> connect(const std::string& host, int port, std::string& err);
    // Unconnected socket on 127.0.0.1 (SOCKS5 UDP relay): send() answers whoever recv() last heard from.
    static std::shared_ptr<UdpSock> bindLocal(int& port);
    bool send(const uint8_t* d, size_t n);
    // >0 bytes received, 0 = timeout, <0 = closed
    long recv(uint8_t* buf, size_t n, int timeoutMs);
    void close();
private:
    intptr_t fd_ = -1;
    bool local_ = false;
    std::atomic<int> peer_{0};          // port of the 127.0.0.1 client
    std::atomic<bool> closed_{false};
};
using UdpPtr = std::shared_ptr<UdpSock>;

// All addresses of a host, IPv4 first (cached as for tcpConnect).
std::vector<std::string> resolveAll(const std::string& host, std::string& err);
// Nothing answers at its addresses: look them up again next time (a pinned one stays).
void doubtHost(const std::string& host);

struct NetAddr {                          // an IP address
    bool v6 = false; uint8_t ip[16] = {0};
    bool parse(const std::string& s);
    bool operator==(const NetAddr& o) const;
};
// Unconnected UDP socket (server type UDP: one socket, many server ports). One thread receives, any may send.
class UdpPort {
public:
    ~UdpPort();
    // viaHost: takes the network adapter that routeHostVia() set for this host
    static std::shared_ptr<UdpPort> open(bool v6, const std::string& viaHost, std::string& err);
    bool sendTo(const NetAddr& to, int port, const uint8_t* d, size_t n);      // waits a moment when the send buffer is full
    // >0 bytes, 0 = nothing within timeoutMs, <0 = closed
    long recvFrom(uint8_t* buf, size_t n, int timeoutMs, NetAddr& from, int& port);
    void close() { closed_ = true; }      // the receiving thread ends soon after; the socket goes with the last user
private:
    intptr_t fd_ = -1; bool v6_ = false;
    std::atomic<bool> closed_{false};
};
// Our own address on the way to that one, empty without a network.
std::string localAddrFor(const NetAddr& to, const std::string& viaHost);

// listening socket for the local proxy
class Listener {
public:
    ~Listener();
    bool listen(const std::string& addr, int port, std::string& err);   // port 0 = pick one
    SockPtr accept();                                                   // nullptr once closed
    int port() const { return port_; }
    void close();
private:
    std::atomic<intptr_t> fd_{-1};
    int port_ = 0;
};

// reads an HTTP head (up to and including the blank line), byte by byte so nothing extra is consumed
bool readHttpHead(ISock& s, std::string& head);
std::string httpStatusLine(const std::string& head);

}  // namespace ajk
