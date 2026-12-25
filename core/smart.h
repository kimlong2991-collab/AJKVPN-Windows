// Smart connect: which server works, and which of them is the fastest right now (like SmartPick.kt on the phone).
// Every server gets the same real test: a web request through it and the time of the answer on the open connection. A server that only
// accepts connections but carries nothing (an ended V2RAY account, a CDN whose server is off) fails it.
#pragma once
#include "profile.h"
#include <functional>
#include <string>
#include <vector>

namespace ajk {

struct SmartItem { std::string id; Profile p; };
// Milliseconds, -1 = does not work. Blocking, at most ~8 s (DNS tunnels ~18 s).
long smartMeasure(const Profile& p);
// Does the server carry traffic right now? A real answer through it, on a new connection, from one of two well-known places (the second is
// asked when the first is slow). Empty = yes, else the reason. DNS tunnels get twice the time.
std::string serverTrouble(const Profile& p, int limitMs);
// Index of the fastest working server, -1 = none / stopped. DNS tunnels only when nothing else works. Blocking.
int smartBest(const std::vector<SmartItem>& items, const std::function<bool()>& stopped, const std::function<long(const Profile&)>& measure = smartMeasure);

// Every address a client of this profile dials itself (server, its HTTP proxy, DNS resolvers).
std::vector<std::string> dialHosts(const Profile& p);

}  // namespace ajk
