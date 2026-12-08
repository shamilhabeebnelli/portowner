// portowner - find out which process owns a port
// Copyright (C) 2026 Shamil Habeeb Nelli
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.

#include <algorithm>
#include <cctype>
#include <csignal>
#include <cerrno>
#include <cstring>
#include <dirent.h>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <pwd.h>
#include <set>
#include <sstream>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <unistd.h>
#include <vector>

using std::string;
using std::vector;

struct SockEntry {
    string proto;      // tcp, tcp6, udp, udp6
    string local_ip;   // human readable
    int local_port = 0;
    string state;      // LISTEN, ESTABLISHED, ...
    unsigned int uid = 0;
    unsigned long inode = 0;
};

struct Owner {
    int pid = 0;
    string name;
    string cmdline;
    string user;
    string started;    // human readable start time
};

// ---------- parsing (unit tested) ----------

static vector<string> split_ws(const string& line) {
    std::istringstream in(line);
    vector<string> out;
    string tok;
    while (in >> tok) out.push_back(tok);
    return out;
}

// "0100007F:1F90" (v4, little-endian hex) -> "127.0.0.1"
static string ip4_from_hex(const string& hex8) {
    if (hex8.size() != 8) return hex8;
    unsigned int b[4];
    for (int i = 0; i < 4; i++) {
        b[i] = 0;
        for (int j = 0; j < 2; j++) {
            char c = hex8[i * 2 + j];
            unsigned int v = (c >= '0' && c <= '9') ? c - '0'
                           : (c >= 'a' && c <= 'f') ? c - 'a' + 10
                           : (c >= 'A' && c <= 'F') ? c - 'A' + 10 : 0;
            b[i] = b[i] * 16 + v;
        }
    }
    std::ostringstream out;
    out << b[3] << '.' << b[2] << '.' << b[1] << '.' << b[0];
    return out.str();
}

// 32 hex chars (4 x 8, each 32-bit word little-endian) -> compressed-ish v6
static string ip6_from_hex(const string& hex32) {
    if (hex32.size() != 32) return hex32;
    unsigned short w[8];
    for (int i = 0; i < 4; i++) {
        unsigned int word = 0;
        for (int j = 0; j < 8; j++) {
            char c = hex32[i * 8 + j];
            unsigned int v = (c >= '0' && c <= '9') ? c - '0'
                           : (c >= 'a' && c <= 'f') ? c - 'a' + 10
                           : (c >= 'A' && c <= 'F') ? c - 'A' + 10 : 0;
            word = word * 16 + v;
        }
        // /proc stores each 32-bit word little-endian
        w[i * 2]     = (word & 0xFF) << 8 | ((word >> 8) & 0xFF);
        w[i * 2 + 1] = ((word >> 16) & 0xFF) << 8 | ((word >> 24) & 0xFF);
    }
    std::ostringstream out;
    for (int i = 0; i < 8; i++) {
        if (i) out << ':';
        out << std::hex << w[i];
    }
    return out.str();
}

static string state_name(const string& code) {
    static const std::map<string, string> names = {
        {"01", "ESTABLISHED"}, {"02", "SYN_SENT"}, {"03", "SYN_RECV"},
        {"04", "FIN_WAIT1"}, {"05", "FIN_WAIT2"}, {"06", "TIME_WAIT"},
        {"07", "CLOSE"}, {"08", "CLOSE_WAIT"}, {"09", "LAST_ACK"},
        {"0A", "LISTEN"}, {"0B", "CLOSING"}, {"0C", "NEW_SYN_RECV"},
    };
    auto it = names.find(code);
    return it == names.end() ? code : it->second;
}

// Parse one /proc/net/{tcp,tcp6,udp,udp6} stream. Header line is skipped.
static vector<SockEntry> parse_net_stream(std::istream& in, const string& proto) {
    vector<SockEntry> out;
    string line;
    bool header = true;
    while (std::getline(in, line)) {
        if (header) { header = false; continue; }
        auto f = split_ws(line);
        if (f.size() < 10) continue;
        SockEntry e;
        e.proto = proto;
        auto local = f[1];
        auto colon = local.find(':');
        if (colon == string::npos) continue;
        string iphex = local.substr(0, colon);
        string porthex = local.substr(colon + 1);
        if (proto == "tcp" || proto == "udp") e.local_ip = ip4_from_hex(iphex);
        else e.local_ip = ip6_from_hex(iphex);
        e.local_port = (int)std::stoul(porthex, nullptr, 16);
        e.state = state_name(f[3]);
        e.uid = (unsigned int)std::stoul(f[7]);
        e.inode = std::stoul(f[9]);
        if (e.inode == 0) continue;
        out.push_back(e);
    }
    return out;
}

// "cmd\0--flag\0value\0" -> "cmd --flag value"
static string join_cmdline(const string& raw) {
    string out = raw;
    std::replace(out.begin(), out.end(), '\0', ' ');
    while (!out.empty() && out.back() == ' ') out.pop_back();
    return out;
}

// ---------- live system reads ----------

static vector<SockEntry> read_all_sockets() {
    vector<SockEntry> all;
    const char* files[][2] = {
        {"/proc/net/tcp", "tcp"}, {"/proc/net/tcp6", "tcp6"},
        {"/proc/net/udp", "udp"}, {"/proc/net/udp6", "udp6"},
    };
    for (auto& f : files) {
        std::ifstream in(f[0]);
        if (!in) continue;
        auto part = parse_net_stream(in, f[1]);
        all.insert(all.end(), part.begin(), part.end());
    }
    return all;
}

static bool is_digits(const string& s) {
    return !s.empty() && std::all_of(s.begin(), s.end(), ::isdigit);
}

// inode -> pid, by walking /proc/<pid>/fd symlinks
static std::map<unsigned long, int> inode_pid_map() {
    std::map<unsigned long, int> out;
    DIR* proc = opendir("/proc");
    if (!proc) return out;
    struct dirent* de;
    while ((de = readdir(proc))) {
        if (!is_digits(de->d_name)) continue;
        int pid = std::stoi(de->d_name);
        string fddir = string("/proc/") + de->d_name + "/fd";
        DIR* fds = opendir(fddir.c_str());
        if (!fds) continue;
        struct dirent* fe;
        while ((fe = readdir(fds))) {
            if (fe->d_name[0] == '.') continue;
            char buf[64];
            string path = fddir + "/" + fe->d_name;
            ssize_t n = readlink(path.c_str(), buf, sizeof(buf) - 1);
            if (n <= 0) continue;
            buf[n] = 0;
            string target(buf);
            if (target.rfind("socket:[", 0) != 0) continue;
            unsigned long inode = std::stoul(target.substr(8, target.size() - 9));
            if (out.find(inode) == out.end()) out[inode] = pid;
        }
        closedir(fds);
    }
    closedir(proc);
    return out;
}

static string read_first_line(const string& path) {
    std::ifstream in(path);
    string line;
    std::getline(in, line);
    return line;
}

static string user_of_uid(unsigned int uid) {
    struct passwd* pw = getpwuid(uid);
    return pw ? pw->pw_name : std::to_string(uid);
}

static string started_of_pid(int pid) {
    std::ifstream in("/proc/" + std::to_string(pid) + "/stat");
    string stat;
    std::getline(in, stat);
    auto rp = stat.rfind(')');           // comm may contain spaces
    if (rp == string::npos) return "-";
    auto f = split_ws(stat.substr(rp + 1)); // field 3 is f[0] here
    if (f.size() < 20) return "-";
    unsigned long long start_ticks = std::stoull(f[19]); // field 22 overall
    long hz = sysconf(_SC_CLK_TCK);
    std::ifstream bin("/proc/stat");
    string line;
    unsigned long long btime = 0;
    while (std::getline(bin, line)) {
        if (line.rfind("btime ", 0) == 0) { btime = std::stoull(line.substr(6)); break; }
    }
    if (!btime || hz <= 0) return "-";
    time_t t = (time_t)(btime + start_ticks / (unsigned long long)hz);
    char buf[32];
    struct tm tmv;
    localtime_r(&t, &tmv);
    strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M", &tmv);
    return buf;
}

static Owner owner_of_pid(int pid) {
    Owner o;
    o.pid = pid;
    o.name = read_first_line("/proc/" + std::to_string(pid) + "/comm");
    std::ifstream in("/proc/" + std::to_string(pid) + "/cmdline");
    std::ostringstream raw;
    raw << in.rdbuf();
    o.cmdline = join_cmdline(raw.str());
    if (o.cmdline.empty()) o.cmdline = "[" + o.name + "]";
    struct stat st;
    if (stat(("/proc/" + std::to_string(pid)).c_str(), &st) == 0)
        o.user = user_of_uid(st.st_uid);
    o.started = started_of_pid(pid);
    return o;
}

// ---------- commands ----------

static const char* VERSION = "1.0.0";

static void print_help() {
    std::cout <<
        "portowner " << VERSION << " - find which process owns a port\n"
        "\n"
        "usage:\n"
        "  portowner <port>          show the process bound to a port\n"
        "  portowner --all           list every socket with its owner\n"
        "  portowner --free [start]  print the first free TCP port from start (default 1024)\n"
        "  portowner --kill <port>   terminate the process owning a port (asks first)\n"
        "\n"
        "options:\n"
        "  --json     machine-readable output\n"
        "  --yes      do not ask before killing\n"
        "  --help     this help\n"
        "  --version  print version\n";
}

static string json_escape(const string& s) {
    string out;
    for (char c : s) {
        if (c == '"' || c == '\\') { out += '\\'; out += c; }
        else if ((unsigned char)c < 0x20) { char b[8]; snprintf(b, 8, "\\u%04x", c); out += b; }
        else out += c;
    }
    return out;
}

struct Row {
    SockEntry sock;
    Owner owner;      // pid 0 when unresolved
    bool has_owner = false;
};

static vector<Row> resolve(const vector<SockEntry>& socks) {
    auto map = inode_pid_map();
    vector<Row> rows;
    std::map<int, Owner> cache;
    for (auto& s : socks) {
        Row r;
        r.sock = s;
        auto it = map.find(s.inode);
        if (it != map.end()) {
            if (!cache.count(it->second)) cache[it->second] = owner_of_pid(it->second);
            r.owner = cache[it->second];
            r.has_owner = true;
        }
        rows.push_back(r);
    }
    return rows;
}

static void print_table(vector<Row>& rows) {
    std::cout << std::left
              << std::setw(6)  << "PROTO"
              << std::setw(24) << "ADDRESS"
              << std::setw(14) << "STATE"
              << std::setw(8)  << "PID"
              << std::setw(12) << "USER"
              << std::setw(18) << "PROCESS"
              << "COMMAND" << "\n";
    for (auto& r : rows) {
        string addr = r.sock.local_ip + ":" + std::to_string(r.sock.local_port);
        std::cout << std::left
                  << std::setw(6)  << r.sock.proto
                  << std::setw(24) << addr
                  << std::setw(14) << r.sock.state
                  << std::setw(8)  << (r.has_owner ? std::to_string(r.owner.pid) : "-")
                  << std::setw(12) << (r.has_owner ? r.owner.user : "-")
                  << std::setw(18) << (r.has_owner ? r.owner.name : "-")
                  << (r.has_owner ? r.owner.cmdline : "") << "\n";
    }
}

static void print_json(vector<Row>& rows) {
    std::cout << "[";
    bool first = true;
    for (auto& r : rows) {
        if (!first) std::cout << ",";
        first = false;
        std::cout << "{\"proto\":\"" << r.sock.proto
                  << "\",\"address\":\"" << json_escape(r.sock.local_ip)
                  << "\",\"port\":" << r.sock.local_port
                  << ",\"state\":\"" << r.sock.state << "\"";
        if (r.has_owner) {
            std::cout << ",\"pid\":" << r.owner.pid
                      << ",\"user\":\"" << json_escape(r.owner.user)
                      << "\",\"process\":\"" << json_escape(r.owner.name)
                      << "\",\"started\":\"" << r.owner.started
                      << "\",\"command\":\"" << json_escape(r.owner.cmdline) << "\"";
        }
        std::cout << "}";
    }
    std::cout << "]\n";
}

#ifndef PORTOWNER_NO_MAIN
int main(int argc, char** argv) {
    vector<string> args(argv + 1, argv + argc);
    bool json = false, yes = false;
    vector<string> pos;
    string mode;
    for (size_t i = 0; i < args.size(); i++) {
        if (args[i] == "--json") json = true;
        else if (args[i] == "--yes") yes = true;
        else if (args[i] == "--help") { print_help(); return 0; }
        else if (args[i] == "--version") { std::cout << VERSION << "\n"; return 0; }
        else if (args[i] == "--all" || args[i] == "--free" || args[i] == "--kill") mode = args[i];
        else pos.push_back(args[i]);
    }

    if (mode == "--free") {
        int start = pos.empty() ? 1024 : std::stoi(pos[0]);
        for (int p = start; p < 65535; p++) {
            int fd = socket(AF_INET, SOCK_STREAM, 0);
            if (fd < 0) return 2;
            struct sockaddr_in a{};
            a.sin_family = AF_INET;
            a.sin_addr.s_addr = htonl(INADDR_ANY);
            a.sin_port = htons(p);
            int one = 1;
            setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
            bool free4 = bind(fd, (struct sockaddr*)&a, sizeof(a)) == 0;
            close(fd);
            if (free4) { std::cout << p << "\n"; return 0; }
        }
        return 1;
    }

    auto socks = read_all_sockets();
    vector<SockEntry> want;
    if (mode == "--all") {
        want = socks;
    } else {
        string ports = (mode == "--kill") ? (pos.empty() ? "" : pos[0])
                                          : (pos.empty() ? "" : pos[0]);
        if (ports.empty() || !is_digits(ports)) { print_help(); return 2; }
        int port = std::stoi(ports);
        for (auto& s : socks) if (s.local_port == port) want.push_back(s);
        if (want.empty()) {
            std::cerr << "portowner: no socket on port " << port << "\n";
            return 1;
        }
    }

    auto rows = resolve(want);

    if (mode == "--kill") {
        std::set<int> pids;
        for (auto& r : rows) if (r.has_owner) pids.insert(r.owner.pid);
        if (pids.empty()) { std::cerr << "portowner: no owner found\n"; return 1; }
        if (!yes) {
            std::cout << "kill " << pids.size() << " process(es):";
            for (int p : pids) std::cout << " " << p;
            std::cout << "? [y/N] " << std::flush;
            string ans;
            std::getline(std::cin, ans);
            if (ans != "y" && ans != "Y") { std::cout << "aborted\n"; return 1; }
        }
        int rc = 0;
        for (int p : pids) {
            if (kill(p, SIGTERM) != 0) {
                std::cerr << "portowner: kill " << p << ": " << std::strerror(errno) << "\n";
                rc = 1;
            } else {
                std::cout << "terminated " << p << "\n";
            }
        }
        return rc;
    }

    if (json) print_json(rows); else print_table(rows);
    return 0;
}
#endif
