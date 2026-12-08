// portowner tests - run with: make test
// Copyright (C) 2026 Shamil Habeeb Nelli
// GPL-3.0-or-later, see COPYING.

#include <iostream>
#include <sstream>

#define PORTOWNER_NO_MAIN
#include "portowner.cpp"

static int failures = 0;
static int checks = 0;

#define CHECK(cond) do { \
    checks++; \
    if (!(cond)) { \
        failures++; \
        std::cerr << "FAIL " << __LINE__ << ": " #cond "\n"; \
    } \
} while (0)

int main() {
    // ipv4 hex decode (little-endian)
    CHECK(ip4_from_hex("0100007F") == "127.0.0.1");
    CHECK(ip4_from_hex("00000000") == "0.0.0.0");
    CHECK(ip4_from_hex("6701A8C0") == "192.168.1.103");

    // ipv6 hex decode keeps 8 groups
    CHECK(ip6_from_hex("00000000000000000000000000000000") ==
          "0:0:0:0:0:0:0:0");
    CHECK(ip6_from_hex("00000000000000000000000001000000") ==
          "0:0:0:0:0:0:0:1");

    // state names
    CHECK(state_name("0A") == "LISTEN");
    CHECK(state_name("01") == "ESTABLISHED");
    CHECK(state_name("06") == "TIME_WAIT");
    CHECK(state_name("FF") == "FF");  // unknown passes through

    // /proc/net/tcp fixture: two listeners and one outbound connection
    std::istringstream tcp(
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        "   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 123456 1 0000000000000000 100 0 0 10 0\n"
        "   1: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 234567 1 0000000000000000 100 0 0 10 0\n"
        "   2: 6701A8C0:C084 8EFA444E:0050 01 00000000:00000000 00:00000000 00000000  1000        0 345678 1 0000000000000000 100 0 0 10 0\n");
    auto v4 = parse_net_stream(tcp, "tcp");
    CHECK(v4.size() == 3);
    CHECK(v4[0].local_ip == "127.0.0.1");
    CHECK(v4[0].local_port == 8080);
    CHECK(v4[0].state == "LISTEN");
    CHECK(v4[0].uid == 1000);
    CHECK(v4[0].inode == 123456);
    CHECK(v4[1].local_port == 443);
    CHECK(v4[2].local_ip == "192.168.1.103");
    CHECK(v4[2].state == "ESTABLISHED");

    // /proc/net/udp6 fixture
    std::istringstream udp6(
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n"
        "   0: 00000000000000000000000000000000:0035 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000   101        0 456789 2 0000000000000000 0\n");
    auto v6 = parse_net_stream(udp6, "udp6");
    CHECK(v6.size() == 1);
    CHECK(v6[0].local_port == 53);
    CHECK(v6[0].proto == "udp6");
    CHECK(v6[0].local_ip == "0:0:0:0:0:0:0:0");

    // malformed lines are skipped, inode 0 rows dropped
    std::istringstream bad(
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        "garbage line\n"
        "   0: 0100007F:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 0 1 00 100 0 0 10 0\n");
    auto skipped = parse_net_stream(bad, "tcp");
    CHECK(skipped.empty());

    // cmdline join
    const char rawcmd[] = "python3\0-m\0http.server\0";
    CHECK(join_cmdline(string(rawcmd, sizeof(rawcmd) - 1)) == "python3 -m http.server");
    CHECK(join_cmdline("") == "");

    // json escaping
    CHECK(json_escape("a\"b\\c") == "a\\\"b\\\\c");

    std::cout << (checks - failures) << "/" << checks << " checks passed\n";
    return failures ? 1 : 0;
}
