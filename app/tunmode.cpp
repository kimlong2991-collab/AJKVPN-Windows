#include "tunmode.h"
#include "../core/net.h"
#include "../core/smart.h"
#include "../core/warp.h"

#ifndef _WIN32
// ---------------------------------------------------------------- non-Windows stub (keeps the project buildable on Linux)
struct TunSession::Impl {};
TunSession::TunSession() {}
TunSession::~TunSession() {}
bool TunSession::start(std::shared_ptr<ajk::Client>, int, const std::string&, std::string& err) { err = "TUN mode is only available on Windows"; return false; }
bool TunSession::startWith(bool, std::shared_ptr<ajk::Client>, int, const std::string&, std::string& err) { err = "TUN mode is only available on Windows"; return false; }
bool TunSession::startWarp(std::shared_ptr<ajk::Client>, int, const std::string&, std::string& err) { err = "TUN mode is only available on Windows"; return false; }
bool TunSession::routeServer(std::string& err) { err = "TUN mode is only available on Windows"; return false; }
void TunSession::stop() {}
void TunSession::refreshRoutes() {}
unsigned TunSession::realInterface() { return 0; }
bool TunSession::switchServer(std::shared_ptr<ajk::Client>, const std::map<std::string, std::vector<std::string>>&, std::string& err) { err = "TUN mode is only available on Windows"; return false; }
bool TunSession::engineRunning(std::string&) { return true; }
bool TunSession::routesPresent() { return true; }
bool TunSession::isAdmin() { return false; }
bool TunSession::relaunchAsAdmin(const std::string&) { return false; }
bool TunSession::filesPresent(const std::string&, std::string& missing) { missing = "Windows"; return false; }
void TunSession::cleanupStale() {}
bool TunSession::trafficOk(std::string&) { return true; }
uint64_t TunSession::warpUp() const { return 0; }
uint64_t TunSession::warpDown() const { return 0; }
#else
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <shellapi.h>
#include <tlhelp32.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace {
const char* kTunName = "AJKVPN";
const char* kTunAddr = "10.77.0.2";
const char* kTunGw = "10.77.0.1";
const int kTunMtu = 1420;

std::wstring W(const std::string& s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    std::wstring w((size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), &w[0], n);
    return w;
}

// Runs a command line hidden, returns the exit code and its combined output.
DWORD runHidden(const std::string& cmdline, std::string* out = nullptr) {
    SECURITY_ATTRIBUTES sa{sizeof sa, nullptr, TRUE};
    HANDLE rd = nullptr, wr = nullptr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return (DWORD)-1;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si{}; si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW; si.wShowWindow = SW_HIDE;
    si.hStdOutput = wr; si.hStdError = wr;
    PROCESS_INFORMATION pi{};
    std::wstring w = W(cmdline);
    BOOL ok = CreateProcessW(nullptr, &w[0], nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(wr);
    if (!ok) { CloseHandle(rd); return (DWORD)-1; }
    char buf[2048]; DWORD n;
    while (ReadFile(rd, buf, sizeof buf, &n, nullptr) && n) if (out) out->append(buf, n);
    CloseHandle(rd);
    WaitForSingleObject(pi.hProcess, 15000);
    DWORD code = 0; GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    return code;
}

std::string tailOf(const std::string& path, size_t maxBytes = 700) {
    HANDLE h = CreateFileW(W(path).c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return "";
    LARGE_INTEGER sz{}; GetFileSizeEx(h, &sz);
    LONGLONG start = sz.QuadPart > (LONGLONG)maxBytes ? sz.QuadPart - (LONGLONG)maxBytes : 0;
    LARGE_INTEGER pos; pos.QuadPart = start; SetFilePointerEx(h, pos, nullptr, FILE_BEGIN);
    std::string s(maxBytes, '\0'); DWORD n = 0; ReadFile(h, &s[0], (DWORD)maxBytes, &n, nullptr); s.resize(n);
    CloseHandle(h);
    return s;
}

bool fileExists(const std::string& p) { DWORD a = GetFileAttributesW(W(p).c_str()); return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY); }

std::string tempFile(const char* name) { char tmp[MAX_PATH]; DWORD n = GetTempPathA(MAX_PATH, tmp); return std::string(tmp, n) + name; }
std::string routesFile() { return tempFile("ajkvpn-tun-routes.txt"); }

// ---- IP Helper wrappers (no netsh / route.exe text parsing, no locale problems)
SOCKADDR_INET v4(const char* ip) { SOCKADDR_INET a{}; a.si_family = AF_INET; inet_pton(AF_INET, ip, &a.Ipv4.sin_addr); return a; }

bool addRoute(const NET_LUID& luid, NET_IFINDEX index, const SOCKADDR_INET& dest, UINT8 prefix, const SOCKADDR_INET& nextHop, ULONG metric, MIB_IPFORWARD_ROW2& made, DWORD& err) {
    MIB_IPFORWARD_ROW2 row; InitializeIpForwardEntry(&row);
    row.InterfaceLuid = luid; row.InterfaceIndex = index;
    row.DestinationPrefix.Prefix = dest; row.DestinationPrefix.PrefixLength = prefix;
    row.NextHop = nextHop;                                         // all zero = on-link
    row.Metric = metric; row.Protocol = MIB_IPPROTO_NETMGMT; row.Origin = NlroManual;
    row.ValidLifetime = 0xffffffff; row.PreferredLifetime = 0xffffffff;
    err = CreateIpForwardEntry2(&row);
    if (err == NO_ERROR || err == ERROR_OBJECT_ALREADY_EXISTS) { made = row; return true; }
    return false;
}

// Route one server address around the tunnel: same next hop / interface as the best current route to it.
bool bypassRoute(const std::string& ip, MIB_IPFORWARD_ROW2& made, std::string& why) {
    SOCKADDR_INET dest = v4(ip.c_str());
    MIB_IPFORWARD_ROW2 best{}; SOCKADDR_INET src{};
    DWORD r = GetBestRoute2(nullptr, 0, nullptr, &dest, 0, &best, &src);
    if (r != NO_ERROR) { why = "no route to the server (error " + std::to_string(r) + ")"; return false; }
    DWORD e = 0;
    if (!addRoute(best.InterfaceLuid, best.InterfaceIndex, dest, 32, best.NextHop, 1, made, e)) { why = "cannot add the bypass route (error " + std::to_string(e) + ")"; return false; }
    return true;
}

// Best route to `ip` that does NOT use the TUN adapter (longest prefix, then lowest route + interface metric). Used after a
// network change, when the TUN's two /1 routes would otherwise win.
bool bestRealRoute(const std::string& ip, const NET_LUID& tun, MIB_IPFORWARD_ROW2& out) {
    SOCKADDR_INET dest = v4(ip.c_str());
    uint32_t d = ntohl(dest.Ipv4.sin_addr.s_addr);
    PMIB_IPFORWARD_TABLE2 t = nullptr;
    if (GetIpForwardTable2(AF_INET, &t) != NO_ERROR || !t) return false;
    int bestLen = -1; ULONG bestMetric = 0xffffffff; bool found = false;
    for (ULONG i = 0; i < t->NumEntries; i++) {
        const MIB_IPFORWARD_ROW2& r = t->Table[i];
        if (r.InterfaceLuid.Value == tun.Value) continue;
        int len = r.DestinationPrefix.PrefixLength;
        if (len == 32 && r.DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr == dest.Ipv4.sin_addr.s_addr) continue;   // our own old bypass route
        uint32_t net = ntohl(r.DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr);
        uint32_t mask = len == 0 ? 0 : 0xffffffffu << (32 - len);
        if ((d & mask) != (net & mask)) continue;
        MIB_IPINTERFACE_ROW ir; InitializeIpInterfaceEntry(&ir); ir.Family = AF_INET; ir.InterfaceLuid = r.InterfaceLuid;
        if (GetIpInterfaceEntry(&ir) != NO_ERROR || !ir.Connected) continue;
        ULONG metric = r.Metric + ir.Metric;
        if (len > bestLen || (len == bestLen && metric < bestMetric)) { bestLen = len; bestMetric = metric; out = r; found = true; }
    }
    FreeMibTable(t);
    return found;
}

// The next three were done by starting route.exe, taskkill, netsh and ipconfig: 0.1 - 0.5 s each, 1 - 2 s of every connect.
// A program left behind by a crashed run.
void killEngine(const wchar_t* exe) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    PROCESSENTRY32W e; memset(&e, 0, sizeof e); e.dwSize = sizeof e;
    for (BOOL ok = Process32FirstW(snap, &e); ok; ok = Process32NextW(snap, &e)) {
        if (_wcsicmp(e.szExeFile, exe) != 0) continue;
        HANDLE p = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, e.th32ProcessID);
        if (!p) continue;
        TerminateProcess(p, 0); WaitForSingleObject(p, 2000); CloseHandle(p);
    }
    CloseHandle(snap);
}
// Every route to exactly this address (a bypass route of a crashed run).
void removeHostRoutes(const std::string& ip) {
    const SOCKADDR_INET dest = v4(ip.c_str());
    PMIB_IPFORWARD_TABLE2 t = nullptr;
    if (GetIpForwardTable2(AF_INET, &t) != NO_ERROR || !t) return;
    for (ULONG i = 0; i < t->NumEntries; i++)
        if (t->Table[i].DestinationPrefix.PrefixLength == 32 && t->Table[i].DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr == dest.Ipv4.sin_addr.s_addr) DeleteIpForwardEntry2(&t->Table[i]);
    FreeMibTable(t);
}
void flushDns() {
    static BOOL(WINAPI* flush)() = [] {
        HMODULE m = LoadLibraryExW(L"dnsapi.dll", nullptr, 0x00000800 /* LOAD_LIBRARY_SEARCH_SYSTEM32 */);
        BOOL(WINAPI* f)() = nullptr;
        if (m) *(FARPROC*)&f = GetProcAddress(m, "DnsFlushResolverCache");
        return f;
    }();
    if (!flush || !flush()) runHidden("ipconfig /flushdns");
}
// The adapter's DNS servers. Windows 10 2004 and later have a call for it, older ones need netsh.
void setDnsServers(const NET_LUID& luid, const std::string& first, const std::string& second = "") {
    struct Settings {                                              // DNS_INTERFACE_SETTINGS, version 1 (not in older SDKs)
        ULONG Version; ULONG64 Flags; PWSTR Domain, NameServer, SearchList;
        ULONG RegistrationEnabled, RegisterAdapterName, EnableLLMNR, QueryAdapterName; PWSTR ProfileNameServer;
    };
    typedef DWORD(WINAPI* SetFn)(GUID, const Settings*);
    static SetFn set = [] { SetFn f = nullptr; if (HMODULE m = GetModuleHandleW(L"iphlpapi.dll")) *(FARPROC*)&f = GetProcAddress(m, "SetInterfaceDnsSettings"); return f; }();
    GUID id{};
    if (set && ConvertInterfaceLuidToGuid(&luid, &id) == NO_ERROR) {
        std::wstring list = W(second.empty() ? first : first + "," + second);
        Settings s; memset(&s, 0, sizeof s);
        s.Version = 1; s.Flags = 0x0002 /* DNS_SETTING_NAMESERVER */; s.NameServer = &list[0];
        if (set(id, &s) == NO_ERROR) return;
    }
    const std::string n = std::string("\"") + kTunName + "\"";
    if (runHidden("netsh interface ipv4 set dnsservers name=" + n + " source=static address=" + first + " validate=no") != 0)
        runHidden("netsh interface ip set dns name=" + n + " static " + first + " validate=no");
    if (!second.empty()) runHidden("netsh interface ipv4 add dnsservers name=" + n + " address=" + second + " index=2 validate=no");
}

// One plain HTTP request to 1.1.1.1:443 made by THIS process: it follows the routing table, so it goes
// Wintun -> hev-socks5-tunnel (or tun2socks) -> local SOCKS5 -> AJK tunnel. Cloudflare answers plain HTTP on 443 with a 400 page: any bytes back = it works.
bool trafficPasses(int timeoutMs) {
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return false;
    u_long nb = 1; ioctlsocket(s, FIONBIO, &nb);
    sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = htons(443); inet_pton(AF_INET, "1.1.1.1", &a.sin_addr);
    connect(s, (sockaddr*)&a, sizeof a);
    auto t0 = std::chrono::steady_clock::now();
    auto left = [&] { return timeoutMs - (int)std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count(); };
    bool ok = false;
    WSAPOLLFD p{}; p.fd = s; p.events = POLLWRNORM;
    if (WSAPoll(&p, 1, std::max(1, left())) > 0 && (p.revents & POLLWRNORM) && !(p.revents & (POLLERR | POLLHUP))) {
        const char* req = "GET / HTTP/1.0\r\nHost: 1.1.1.1\r\nConnection: close\r\n\r\n";
        send(s, req, (int)strlen(req), 0);
        while (left() > 0) {
            WSAPOLLFD r{}; r.fd = s; r.events = POLLRDNORM;
            int n = WSAPoll(&r, 1, std::min(left(), 500));
            if (n > 0) { char b[256]; int got = recv(s, b, sizeof b, 0); if (got > 0) { ok = true; break; } if (got == 0 || WSAGetLastError() != WSAEWOULDBLOCK) break; }
        }
    }
    closesocket(s);
    return ok;
}

// ---- Wintun, used directly for Cloudflare WARP (hev-socks5-tunnel opens it itself otherwise). wintun.dll is loaded at run time.
typedef void* WINTUN_ADAPTER_HANDLE;
typedef void* WINTUN_SESSION_HANDLE;
struct WintunApi {
    HMODULE dll = nullptr;
    WINTUN_ADAPTER_HANDLE(WINAPI* CreateAdapter)(LPCWSTR, LPCWSTR, const GUID*) = nullptr;
    WINTUN_ADAPTER_HANDLE(WINAPI* OpenAdapter)(LPCWSTR) = nullptr;
    void(WINAPI* CloseAdapter)(WINTUN_ADAPTER_HANDLE) = nullptr;
    void(WINAPI* GetAdapterLUID)(WINTUN_ADAPTER_HANDLE, NET_LUID*) = nullptr;
    WINTUN_SESSION_HANDLE(WINAPI* StartSession)(WINTUN_ADAPTER_HANDLE, DWORD) = nullptr;
    void(WINAPI* EndSession)(WINTUN_SESSION_HANDLE) = nullptr;
    HANDLE(WINAPI* GetReadWaitEvent)(WINTUN_SESSION_HANDLE) = nullptr;
    BYTE*(WINAPI* ReceivePacket)(WINTUN_SESSION_HANDLE, DWORD*) = nullptr;
    void(WINAPI* ReleaseReceivePacket)(WINTUN_SESSION_HANDLE, const BYTE*) = nullptr;
    BYTE*(WINAPI* AllocateSendPacket)(WINTUN_SESSION_HANDLE, DWORD) = nullptr;
    void(WINAPI* SendPacket)(WINTUN_SESSION_HANDLE, const BYTE*) = nullptr;
    bool load(const std::string& dir) {
        dll = LoadLibraryExW(W(dir + "\\wintun.dll").c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
        if (!dll) return false;
#define WT(f) *(FARPROC*)&f = GetProcAddress(dll, "Wintun" #f); if (!f) { FreeLibrary(dll); dll = nullptr; return false; }
        WT(CreateAdapter) WT(OpenAdapter) WT(CloseAdapter) WT(GetAdapterLUID) WT(StartSession) WT(EndSession)
        WT(GetReadWaitEvent) WT(ReceivePacket) WT(ReleaseReceivePacket) WT(AllocateSendPacket) WT(SendPacket)
#undef WT
        return true;
    }
};
}  // namespace

struct TunSession::Impl {
    HANDLE job = nullptr, proc = nullptr;
    std::atomic<bool> run{false};
    // the DNS forwarder's socket; answers still under way when the session ends find it closed
    struct DnsSock {
        SOCKET s = INVALID_SOCKET; std::mutex m;
        void send(const ajk::Bytes& r, const sockaddr_in& to) { std::lock_guard<std::mutex> g(m); if (s != INVALID_SOCKET) sendto(s, (const char*)r.data(), (int)r.size(), 0, (const sockaddr*)&to, sizeof to); }
        void close() { std::lock_guard<std::mutex> g(m); if (s != INVALID_SOCKET) { closesocket(s); s = INVALID_SOCKET; } }
    };
    std::shared_ptr<DnsSock> udp;
    std::shared_ptr<ajk::DnsProxy> dns;
    std::thread dnsThread;
    std::shared_ptr<ajk::Client> client;
    std::vector<std::string> pinnedHosts;
    std::vector<std::string> bypassIps;
    std::vector<MIB_IPFORWARD_ROW2> routes;                       // every route this session made (deleted again in stop())
    std::vector<MIB_IPFORWARD_ROW2> bypassRows;                   // the server bypass routes (re-made after a network change)
    NET_LUID tunLuid{};
    std::mutex routeMu;
    std::string logPath;
    // Cloudflare WARP: Wintun session in this process + WireGuard
    WintunApi wt;
    WINTUN_ADAPTER_HANDLE adapter = nullptr;
    WINTUN_SESSION_HANDLE session = nullptr;
    std::mutex sendMu;
    std::thread reader;
    std::unique_ptr<ajk::WarpPlane> warp;

    // a packet from WARP for the adapter
    void writePacket(const uint8_t* p, size_t n) {
        std::lock_guard<std::mutex> g(sendMu);
        if (!session || n == 0 || n > 0xFFFF) return;
        BYTE* b = wt.AllocateSendPacket(session, (DWORD)n);
        if (!b) return;                                            // ring full: dropped, like on any link
        memcpy(b, p, n);
        wt.SendPacket(session, b);
    }
    // the adapter's packets go into WireGuard
    void readLoop() {
        HANDLE ev = wt.GetReadWaitEvent(session);
        while (run) {
            DWORD n = 0;
            BYTE* p = wt.ReceivePacket(session, &n);
            if (p) {
                if (warp) warp->input(p, n);
                wt.ReleaseReceivePacket(session, p);
                continue;
            }
            DWORD e = GetLastError();
            if (e == ERROR_NO_MORE_ITEMS) { WaitForSingleObject(ev, 250); continue; }
            break;                                                 // ERROR_HANDLE_EOF: the session ended
        }
    }

    void dnsLoop() {
        std::vector<char> buf(4096);
        auto sock = udp;
        while (run) {
            sockaddr_in from{}; int fl = sizeof from;
            int n = recvfrom(sock->s, buf.data(), (int)buf.size(), 0, (sockaddr*)&from, &fl);
            if (n < 0) { if (!run) break; Sleep(20); continue; }
            dns->query(ajk::Bytes(buf.begin(), buf.begin() + n), [sock, from](const ajk::Bytes& r) { sock->send(r, from); });
        }
    }
    // for cleanupStale(): the bypass routes a crashed app leaves behind
    void saveRoutes() {
        std::string rf; for (auto& ip : bypassIps) rf += ip + "\n";
        HANDLE f = CreateFileW(W(routesFile()).c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (f != INVALID_HANDLE_VALUE) { DWORD n; WriteFile(f, rf.data(), (DWORD)rf.size(), &n, nullptr); CloseHandle(f); }
    }
};

TunSession::TunSession() : d_(new Impl) {}
TunSession::~TunSession() { stop(); }

bool TunSession::isAdmin() {
    BOOL admin = FALSE; PSID grp = nullptr; SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    if (AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &grp)) {
        CheckTokenMembership(nullptr, grp, &admin); FreeSid(grp);
    }
    return admin != FALSE;
}

bool TunSession::relaunchAsAdmin(const std::string& args) {
    wchar_t exe[MAX_PATH]; GetModuleFileNameW(nullptr, exe, MAX_PATH);
    std::wstring wa = W(args);
    HINSTANCE r = ShellExecuteW(nullptr, L"runas", exe, wa.c_str(), nullptr, SW_SHOWNORMAL);
    return (INT_PTR)r > 32;
}

bool TunSession::filesPresent(const std::string& dir, std::string& missing) {
    missing.clear();
    if (!fileExists(dir + "\\wintun.dll")) missing = "wintun.dll";
    if (!fileExists(dir + "\\hev-socks5-tunnel.exe") && !fileExists(dir + "\\tun2socks.exe"))
        missing += std::string(missing.empty() ? "" : ", ") + "hev-socks5-tunnel.exe";
    return missing.empty();
}

void TunSession::cleanupStale() {
    if (!isAdmin()) return;
    std::string list = tailOf(routesFile(), 8192);
    size_t pos = 0;
    while (pos < list.size()) {
        size_t e = list.find('\n', pos); if (e == std::string::npos) e = list.size();
        std::string ip = list.substr(pos, e - pos);
        while (!ip.empty() && (ip.back() == '\r' || ip.back() == ' ')) ip.pop_back();
        if (!ip.empty() && ip.find_first_not_of("0123456789.") == std::string::npos) removeHostRoutes(ip);
        pos = e + 1;
    }
    DeleteFileW(W(routesFile()).c_str());
    killEngine(L"hev-socks5-tunnel.exe");
    killEngine(L"tun2socks.exe");
}

// 1. of TUN mode and of WARP: every address this client dials is resolved once, pinned and routed around the tunnel.
bool TunSession::routeServer(std::string& err) {
    Impl& d = *d_;
    // 1. Every address this client dials (server, its HTTP proxy, a custom AJKDNS resolver) is resolved ONCE now, pinned (no later DNS
    //    lookup can ever go through the tunnel itself) and routed around the tunnel, or its traffic would loop back into it.
    const ajk::Profile& p = d.client->profile();
    const std::vector<std::string> hosts = ajk::dialHosts(p);
    for (auto& h : hosts) {
        std::string why;
        std::vector<std::string> ips = ajk::resolveV4(h, why);
        if (ips.empty()) { err = "TUN mode needs an IPv4 address for the server"; stop(); return false; }
        ajk::pinHost(h, ips);
        d.pinnedHosts.push_back(h);
        for (auto& ip : ips) {
            bool dup = false; for (auto& x : d.bypassIps) if (x == ip) dup = true;
            if (dup) continue;
            MIB_IPFORWARD_ROW2 made{};
            if (!bypassRoute(ip, made, why)) { err = why; stop(); return false; }
            d.routes.push_back(made); d.bypassRows.push_back(made); d.bypassIps.push_back(ip);
        }
    }
    if (d.bypassIps.empty()) { err = "No route to the server (are you online?)"; stop(); return false; }
    d.saveRoutes();

    return true;
}

// hev-socks5-tunnel first (C + lwIP: lowest latency, least CPU per Mbps). If it cannot start or moves no traffic
// (an old Windows 7 without the needed updates ...), the whole setup is redone with tun2socks when it is shipped too.
bool TunSession::start(std::shared_ptr<ajk::Client> client, int socksPort, const std::string& exeDir, std::string& err) {
    if (warp_) return startWarp(client, socksPort, exeDir, err);
    bool hev = fileExists(exeDir + "\\hev-socks5-tunnel.exe"), t2s = fileExists(exeDir + "\\tun2socks.exe");
    hasT2s_ = t2s;
    if (t2s_ && t2s) hev = false;
    if (hev) {
        if (startWith(true, client, socksPort, exeDir, err)) return true;
        if (!t2s) return false;
        std::string hevErr = err;
        err.clear();
        if (startWith(false, client, socksPort, exeDir, err)) return true;
        err = "hev-socks5-tunnel: " + hevErr + " | tun2socks: " + err;
        return false;
    }
    return startWith(false, client, socksPort, exeDir, err);
}

bool TunSession::startWith(bool hev, std::shared_ptr<ajk::Client> client, int socksPort, const std::string& exeDir, std::string& err) {
    stop();
    hev_ = hev;
    Impl& d = *d_;
    d.client = client;
    if (!isAdmin()) { err = "TUN mode needs administrator rights"; return false; }
    std::string missing;
    if (!filesPresent(exeDir, missing)) { err = "TUN mode needs " + missing + " next to AJKVPN.exe (run scripts\\fetch-tun-deps.ps1)"; return false; }
    WSADATA wd; WSAStartup(MAKEWORD(2, 2), &wd);
    cleanupStale();                                                  // leftovers of a crashed run (routes, a stray tun2socks.exe)
    if (!routeServer(err)) return false;

    // 2. the packet engine (killed automatically if this app dies: job object)
    const std::string engine = hev ? "hev-socks5-tunnel" : "tun2socks";
    d.logPath = tempFile(hev ? "ajkvpn-hev.log" : "ajkvpn-tun2socks.log");
    SECURITY_ATTRIBUTES sa{sizeof sa, nullptr, TRUE};
    HANDLE log = CreateFileW(W(d.logPath).c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    STARTUPINFOW si{}; si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW; si.wShowWindow = SW_HIDE;
    si.hStdOutput = log; si.hStdError = log;
    PROCESS_INFORMATION pi{};
    std::string cmd;
    if (hev) {
        // hev reads a YAML file. MTU 1420, like the phone apps.
        // 4 MB Wintun ring: no dropped packets in a burst at full line speed. SOCKS5 pipeline: greeting + CONNECT in
        // one write, no local round trips per new connection. UDP through UDP ASSOCIATE (games, calls); a quiet UDP
        // session lives 3 min with the gaming switch on (a pause in a match), 1 min otherwise.
        std::string yml =
            std::string("tunnel:\n") +
            "  name: " + kTunName + "\n"
            "  mtu: " + std::to_string(kTunMtu) + "\n"
            "socks5:\n"
            "  port: " + std::to_string(socksPort) + "\n"
            "  address: 127.0.0.1\n"
            "  udp: 'udp'\n"
            "  pipeline: true\n"
            "misc:\n"
            "  task-stack-size: 86016\n"
            "  wintun-ring-capacity: 4194304\n"
            "  tcp-buffer-size: 262144\n"
            "  udp-recv-buffer-size: 1048576\n"
            "  udp-copy-buffer-nums: 32\n"
            "  connect-timeout: 10000\n"
            "  udp-new-timeout: 60000\n"
            "  udp-read-write-timeout: " + std::string(udpGaming_ ? "180000" : "60000") + "\n"
            "  log-level: warn\n";
        std::string cfg = tempFile("ajkvpn-hev.yml");
        HANDLE f = CreateFileW(W(cfg).c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (f == INVALID_HANDLE_VALUE) { err = "Cannot write " + cfg; if (log != INVALID_HANDLE_VALUE) CloseHandle(log); stop(); return false; }
        DWORD n = 0; WriteFile(f, yml.data(), (DWORD)yml.size(), &n, nullptr); CloseHandle(f);
        cmd = "\"" + exeDir + "\\hev-socks5-tunnel.exe\" \"" + cfg + "\"";
    } else {
        cmd = "\"" + exeDir + "\\tun2socks.exe\" -device tun://" + kTunName + " -proxy socks5://127.0.0.1:" + std::to_string(socksPort) + " -mtu " + std::to_string(kTunMtu) + " -loglevel info"
              // tun2socks' TCP stack (gVisor) has small default buffers: 4 MB send / receive + auto-tuning for full speed
              + " -tcp-sndbuf 4MB -tcp-rcvbuf 4MB -tcp-auto-tuning"
              + (udpGaming_ ? " -udp-timeout 3m" : "");
    }
    std::wstring wc = W(cmd), wdir = W(exeDir);
    // above normal priority: a busy PC (a game, a browser) does not delay the packets -> steadier ping
    BOOL ok = CreateProcessW(nullptr, &wc[0], nullptr, nullptr, TRUE, CREATE_NO_WINDOW | ABOVE_NORMAL_PRIORITY_CLASS, nullptr, wdir.c_str(), &si, &pi);
    if (log != INVALID_HANDLE_VALUE) CloseHandle(log);
    if (!ok) { err = "Could not start " + engine + ".exe (error " + std::to_string(GetLastError()) + ")"; stop(); return false; }
    CloseHandle(pi.hThread);
    d.proc = pi.hProcess;
    d.job = CreateJobObjectW(nullptr, nullptr);
    if (d.job) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION jl{}; jl.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(d.job, JobObjectExtendedLimitInformation, &jl, sizeof jl);
        AssignProcessToJobObject(d.job, d.proc);
    }

    // 3. wait for the Wintun adapter to exist AND be up (a leftover adapter of a crashed run exists but stays down until the engine opens it)
    NET_LUID luid{}; NET_IFINDEX idx = 0; bool up = false;
    for (int i = 0; i < 750 && !up; i++) {
        if (WaitForSingleObject(d.proc, 0) == WAIT_OBJECT_0) { err = engine + " stopped: " + tailOf(d.logPath); stop(); return false; }
        if (ConvertInterfaceAliasToLuid(W(kTunName).c_str(), &luid) == NO_ERROR && ConvertInterfaceLuidToIndex(&luid, &idx) == NO_ERROR && idx) {
            MIB_IF_ROW2 row{}; row.InterfaceLuid = luid;
            if (GetIfEntry2(&row) == NO_ERROR && row.OperStatus == IfOperStatusUp) up = true;
        }
        if (!up) Sleep(20);
    }
    if (!up) { err = "The TUN adapter did not come up: " + tailOf(d.logPath); stop(); return false; }
    d.tunLuid = luid;

    // 4. address, metric, routes (two /1 routes beat the default route without touching it), DNS
    MIB_UNICASTIPADDRESS_ROW ar; InitializeUnicastIpAddressEntry(&ar);
    ar.InterfaceLuid = luid; ar.Address = v4(kTunAddr); ar.OnLinkPrefixLength = 24; ar.DadState = IpDadStatePreferred;
    DWORD r = CreateUnicastIpAddressEntry(&ar);
    if (r != NO_ERROR && r != ERROR_OBJECT_ALREADY_EXISTS) {
        std::string n = std::string("\"") + kTunName + "\"";
        if (runHidden("netsh interface ip set address name=" + n + " static " + kTunAddr + " 255.255.255.0") != 0) { err = "Cannot set the TUN adapter address (error " + std::to_string(r) + ")"; stop(); return false; }
    }
    MIB_IPINTERFACE_ROW ir; InitializeIpInterfaceEntry(&ir); ir.Family = AF_INET; ir.InterfaceLuid = luid;
    if (GetIpInterfaceEntry(&ir) == NO_ERROR) { ir.UseAutomaticMetric = FALSE; ir.Metric = 1; ir.SitePrefixLength = 0; ir.NlMtu = kTunMtu; SetIpInterfaceEntry(&ir); }
    {
        SOCKADDR_INET gw = v4(kTunGw); MIB_IPFORWARD_ROW2 made{}; DWORD e = 0;
        bool a = addRoute(luid, idx, v4("0.0.0.0"), 1, gw, 1, made, e); if (a) d.routes.push_back(made);
        bool b = a && addRoute(luid, idx, v4("128.0.0.0"), 1, gw, 1, made, e); if (b) d.routes.push_back(made);
        if (!a || !b) { err = "Cannot add the tunnel routes (error " + std::to_string(e) + ")"; stop(); return false; }
    }
    setDnsServers(luid, kTunAddr);

    // 5. DNS forwarder on the TUN address
    if (!dns_) { auto c = client; dns_ = ajk::DnsProxy::make([c] { return c; }); }
    d.dns = dns_; d.dns->warm();
    d.udp = std::make_shared<Impl::DnsSock>();
    d.udp->s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    { BOOL no = FALSE; DWORD ret = 0; WSAIoctl(d.udp->s, _WSAIOW(IOC_VENDOR, 12), &no, sizeof no, nullptr, 0, &ret, nullptr, nullptr); }   // an app that gave up waiting must not disturb the others' lookups
    sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = htons(53); inet_pton(AF_INET, kTunAddr, &a.sin_addr);
    bool bound = false;
    for (int i = 0; i < 250 && !bound; i++) { if (bind(d.udp->s, (sockaddr*)&a, sizeof a) == 0) bound = true; else Sleep(20); }   // the address may need a moment
    if (!bound) { err = "Cannot start the DNS forwarder on " + std::string(kTunAddr) + ":53 (port 53 is in use?)"; stop(); return false; }
    d.run = true;
    d.dnsThread = std::thread([&d] { d.dnsLoop(); });
    flushDns();

    // 6. end-to-end test. Quick: the caller does it with the VPN already up
    if (!quick_ && !trafficOk(err)) { stop(); return false; }
    return true;
}

bool TunSession::trafficOk(std::string& err) {
    Impl& d = *d_;
    for (int i = 0; i < 2 && (i == 0 || d.run); i++) if (trafficPasses(9000)) return true;
    err = "The TUN adapter is up but no traffic passes through the tunnel. " + std::string(hev_ ? "hev-socks5-tunnel" : "tun2socks") + " log (" + d.logPath + "): " + tailOf(d.logPath, 500);
    return false;
}

// Cloudflare WARP: the PC's packets go through Wintun straight into WireGuard (core/warp.cpp) in this process; WireGuard's
// datagrams go through the AJK server. No hev, no local DNS forwarder: DNS (1.1.1.1) travels inside WARP like everything else.
bool TunSession::startWarp(std::shared_ptr<ajk::Client> client, int socksPort, const std::string& exeDir, std::string& err) {
    stop();
    Impl& d = *d_;
    d.client = client;
    if (!isAdmin()) { err = "TUN mode needs administrator rights"; return false; }
    if (!fileExists(exeDir + "\\wintun.dll")) { err = "Cloudflare WARP needs wintun.dll next to AJKVPN.exe (run scripts\\fetch-tun-deps.ps1)"; return false; }
    WSADATA wd; WSAStartup(MAKEWORD(2, 2), &wd);
    cleanupStale();
    if (!routeServer(err)) return false;

    // 1. WARP: sign-up when needed (through the local proxy -> the server), handshake, and a website name back through it
    ajk::WarpDevice dev;
    try { dev = ajk::warpDevice(socksPort); }
    catch (const std::exception& e) { err = e.what(); stop(); return false; }
    Impl* dp = &d;
    std::shared_ptr<ajk::Client> c = client;
    d.warp.reset(new ajk::WarpPlane(dev, [c](const std::string& h, int port) { return c->openUdp(h, port); },
                                    [dp](const uint8_t* p, size_t n) { dp->writePacket(p, n); }));
    if (!d.warp->connect(22000) || !d.warp->online(15000)) {
        // a device that Cloudflare deleted never gets an answer: sign up again next time (not a fresh one)
        if ((int64_t)time(nullptr) - dev.at > 24 * 3600) ajk::warpForget();
        err = "Cloudflare WARP did not answer through this server. Turn it off in Settings or try another server";
        stop(); return false;
    }
    dev.endpoint = d.warp->endpoint();
    ajk::warpSave(dev);

    // 2. the Wintun adapter and its session (a leftover adapter of a crashed run is reused)
    if (!d.wt.load(exeDir)) { err = "Cannot load wintun.dll"; stop(); return false; }
    std::wstring name = W(kTunName);
    d.adapter = d.wt.OpenAdapter(name.c_str());
    if (!d.adapter) d.adapter = d.wt.CreateAdapter(name.c_str(), name.c_str(), nullptr);
    if (!d.adapter) { err = "Cannot create the TUN adapter (error " + std::to_string(GetLastError()) + ")"; stop(); return false; }
    { std::lock_guard<std::mutex> g(d.sendMu); d.session = d.wt.StartSession(d.adapter, 0x400000); }   // 4 MB ring
    if (!d.session) { err = "Cannot start the TUN adapter session (error " + std::to_string(GetLastError()) + ")"; stop(); return false; }
    NET_LUID luid{}; NET_IFINDEX idx = 0;
    d.wt.GetAdapterLUID(d.adapter, &luid);
    ConvertInterfaceLuidToIndex(&luid, &idx);
    d.tunLuid = luid;
    d.run = true;
    d.reader = std::thread([dp] { dp->readLoop(); });

    // 3. WARP's own address, MTU 1280 (WireGuard inside the tunnel), routes (two /1 beat the default route), DNS 1.1.1.1
    MIB_UNICASTIPADDRESS_ROW ar; InitializeUnicastIpAddressEntry(&ar);
    ar.InterfaceLuid = luid; ar.Address = v4(dev.v4.c_str()); ar.OnLinkPrefixLength = 32; ar.DadState = IpDadStatePreferred;
    DWORD r = CreateUnicastIpAddressEntry(&ar);
    if (r != NO_ERROR && r != ERROR_OBJECT_ALREADY_EXISTS) { err = "Cannot set the TUN adapter address (error " + std::to_string(r) + ")"; stop(); return false; }
    MIB_IPINTERFACE_ROW ir; InitializeIpInterfaceEntry(&ir); ir.Family = AF_INET; ir.InterfaceLuid = luid;
    if (GetIpInterfaceEntry(&ir) == NO_ERROR) { ir.UseAutomaticMetric = FALSE; ir.Metric = 1; ir.SitePrefixLength = 0; ir.NlMtu = ajk::WarpPlane::MTU; SetIpInterfaceEntry(&ir); }
    {
        SOCKADDR_INET onLink = v4("0.0.0.0"); MIB_IPFORWARD_ROW2 made{}; DWORD e = 0;
        bool a = addRoute(luid, idx, v4("0.0.0.0"), 1, onLink, 1, made, e); if (a) d.routes.push_back(made);
        bool b = a && addRoute(luid, idx, v4("128.0.0.0"), 1, onLink, 1, made, e); if (b) d.routes.push_back(made);
        if (!a || !b) { err = "Cannot add the tunnel routes (error " + std::to_string(e) + ")"; stop(); return false; }
    }
    setDnsServers(luid, "1.1.1.1", "1.0.0.1");
    flushDns();

    // 4. end-to-end: a real request through the adapter and WARP
    bool passes = false;
    for (int i = 0; i < 2 && !passes; i++) passes = trafficPasses(9000);
    if (!passes) { err = "Cloudflare WARP is connected but no internet comes through. Turn it off in Settings or try another server"; stop(); return false; }
    return true;
}

uint64_t TunSession::warpUp() const { return d_ && d_->warp ? d_->warp->bytesUp() : 0; }
uint64_t TunSession::warpDown() const { return d_ && d_->warp ? d_->warp->bytesDown() : 0; }

void TunSession::refreshRoutes() {
    if (!d_) return;
    Impl& d = *d_;
    if (d.warp) d.warp->reconnect();                                  // WARP: a new UDP tunnel, the WireGuard session goes on
    std::lock_guard<std::mutex> g(d.routeMu);
    if (!d.run) return;
    for (auto& old : d.bypassRows) {
        DeleteIpForwardEntry2(&old);
        for (auto it = d.routes.begin(); it != d.routes.end(); ++it)
            if (memcmp(&it->DestinationPrefix, &old.DestinationPrefix, sizeof old.DestinationPrefix) == 0 && it->InterfaceLuid.Value == old.InterfaceLuid.Value) { d.routes.erase(it); break; }
    }
    d.bypassRows.clear();
    for (auto& ip : d.bypassIps) {
        MIB_IPFORWARD_ROW2 best{}, made{}; DWORD e = 0;
        if (!bestRealRoute(ip, d.tunLuid, best)) continue;            // offline right now: the next change will try again
        if (addRoute(best.InterfaceLuid, best.InterfaceIndex, v4(ip.c_str()), 32, best.NextHop, 1, made, e)) { d.routes.push_back(made); d.bypassRows.push_back(made); }
    }
}

unsigned TunSession::realInterface() {
    if (!d_ || !d_->run) return 0;
    MIB_IPFORWARD_ROW2 best{};
    return bestRealRoute("1.1.1.1", d_->tunLuid, best) ? (unsigned)best.InterfaceIndex : 0;
}

bool TunSession::switchServer(std::shared_ptr<ajk::Client> client, const std::map<std::string, std::vector<std::string>>& hosts, std::string& err) {
    if (!d_ || warp_) { err = "not possible with WARP"; return false; }
    Impl& d = *d_;
    std::lock_guard<std::mutex> g(d.routeMu);
    if (!d.run) { err = "stopped"; return false; }
    for (auto& h : hosts) {
        if (h.second.empty()) { err = "no address for the server"; return false; }
        for (auto& ip : h.second) {
            if (std::find(d.bypassIps.begin(), d.bypassIps.end(), ip) != d.bypassIps.end()) continue;
            MIB_IPFORWARD_ROW2 best{}, made{}; DWORD e = 0;
            if (!bestRealRoute(ip, d.tunLuid, best)) { err = "offline"; return false; }
            if (!addRoute(best.InterfaceLuid, best.InterfaceIndex, v4(ip.c_str()), 32, best.NextHop, 1, made, e)) { err = "cannot add the bypass route (error " + std::to_string(e) + ")"; return false; }
            d.routes.push_back(made); d.bypassRows.push_back(made); d.bypassIps.push_back(ip);
        }
        ajk::pinHost(h.first, h.second);
        if (std::find(d.pinnedHosts.begin(), d.pinnedHosts.end(), h.first) == d.pinnedHosts.end()) d.pinnedHosts.push_back(h.first);
    }
    d.saveRoutes();
    d.client = client;
    return true;
}

bool TunSession::engineRunning(std::string& log) {
    if (!d_ || !d_->run || !d_->proc) return true;
    if (WaitForSingleObject(d_->proc, 0) != WAIT_OBJECT_0) return true;
    DWORD code = 0; GetExitCodeProcess(d_->proc, &code);
    log = "exit code " + std::to_string(code) + ": " + tailOf(d_->logPath, 300);
    return false;
}

bool TunSession::routesPresent() {
    if (!d_ || !d_->run) return true;
    Impl& d = *d_;
    std::unique_lock<std::mutex> g(d.routeMu, std::try_to_lock);
    if (!g.owns_lock()) return true;                                  // being re-made right now
    if (d.bypassRows.size() < d.bypassIps.size()) return false;       // one could not be made last time (offline)
    for (const auto& made : d.bypassRows) {
        MIB_IPFORWARD_ROW2 r; InitializeIpForwardEntry(&r);
        r.InterfaceLuid = made.InterfaceLuid; r.InterfaceIndex = made.InterfaceIndex;
        r.DestinationPrefix = made.DestinationPrefix; r.NextHop = made.NextHop;
        DWORD e = GetIpForwardEntry2(&r);
        if (e == ERROR_NOT_FOUND || e == ERROR_FILE_NOT_FOUND) return false;
    }
    return true;
}

void TunSession::stop() {
    if (!d_) return;
    Impl& d = *d_;
    d.run = false;
    if (d.warp) d.warp->stop();
    if (d.reader.joinable()) d.reader.join();
    { std::lock_guard<std::mutex> g(d.sendMu);
      if (d.session) { d.wt.EndSession(d.session); d.session = nullptr; } }
    if (d.adapter) { d.wt.CloseAdapter(d.adapter); d.adapter = nullptr; }
    d.warp.reset();
    if (d.wt.dll) { FreeLibrary(d.wt.dll); d.wt.dll = nullptr; }
    if (d.udp) d.udp->close();
    if (d.dnsThread.joinable()) d.dnsThread.join();
    d.udp.reset(); d.dns.reset();
    { std::lock_guard<std::mutex> g(d.routeMu);
      for (auto it = d.routes.rbegin(); it != d.routes.rend(); ++it) DeleteIpForwardEntry2(&*it);
      d.routes.clear(); d.bypassRows.clear(); }
    d.bypassIps.clear();
    DeleteFileW(W(routesFile()).c_str());
    if (d.proc) { TerminateProcess(d.proc, 0); WaitForSingleObject(d.proc, 3000); CloseHandle(d.proc); d.proc = nullptr; }
    if (d.job) { CloseHandle(d.job); d.job = nullptr; }
    for (auto& h : d.pinnedHosts) ajk::unpinHost(h);
    d.pinnedHosts.clear();
    d.client.reset();
    if (d.proc == nullptr && !d.logPath.empty()) flushDns();
}
#endif
