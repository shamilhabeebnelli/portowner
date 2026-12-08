<p align="center">
  <img src="logo.svg" alt="portowner logo" width="140">
</p>

<h1 align="center">portowner</h1>

<p align="center">Find out which process owns a port. One small C++ binary, no dependencies.</p>

## Why

"Something is already on port 8080, but what?" is one of the most asked
questions on Stack Overflow. The usual answers (`lsof -i`, `ss -tlnp`,
`netstat`) need flags nobody remembers and often need sudo. portowner reads
`/proc` directly and answers in one word-style command:

```
$ portowner 8080
PROTO ADDRESS                 STATE         PID     USER        PROCESS           COMMAND
tcp   127.0.0.1:8080          LISTEN        68151   sandbox     python3           python3 -m http.server 8080
```

## Install

```
git clone https://github.com/shamilhabeebnelli/portowner
cd portowner
make
sudo make install
```

Builds with any C++17 compiler. Linux only (it reads `/proc`).

## Usage

```
portowner <port>          show the process bound to a port
portowner --all           list every socket with its owner
portowner --free [start]  print the first free TCP port from start (default 1024)
portowner --kill <port>   terminate the process owning a port (asks first)

--json     machine-readable output
--yes      do not ask before killing
```

Examples:

```
$ portowner --free 9000
9000

$ portowner --json 5432
[{"proto":"tcp","address":"127.0.0.1","port":5432,"state":"LISTEN","pid":1204,"user":"postgres","process":"postgres","started":"2026-12-08 09:14","command":"postgres: checkpointer"}]

$ portowner --kill 8080
kill 1 process(es): 68151? [y/N] y
terminated 68151
```

Exit codes: `0` found / done, `1` nothing on that port, `2` bad arguments.
Made for scripts as much as for humans.

## How it works

No shelling out to `lsof` or `ss`. It parses `/proc/net/tcp`, `tcp6`, `udp`
and `udp6` for sockets, then walks `/proc/<pid>/fd` to match socket inodes to
processes, and reads `comm`, `cmdline` and `stat` for the details. Owners of
sockets in other network namespaces simply show as `-` instead of failing.

## Tests

```
make test
```

Unit tests cover the `/proc/net/*` parsers, address decoding, state names and
output escaping with fixture data, so regressions in parsing get caught
without needing root or a specific machine.

## License

GPL-3.0-or-later and LGPL-3.0-or-later, see [COPYING](COPYING) and
[COPYING.lesser](COPYING.lesser). Copyright (C) 2026 Shamil Habeeb Nelli.
