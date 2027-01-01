# portscan

A simple, dependency-free TCP connect-scan port scanner written in C for Linux.

It attempts a real TCP `connect()` to each port in a given range, using
non-blocking sockets and `select()` so closed or filtered ports time out
quickly instead of hanging the scan. No root privileges are required.

## Features

- Scans a host over a port range (e.g. 1–1024)
- Configurable per-port timeout
- Labels common well-known ports (ssh, http, https, mysql, etc.)
- Single C file, no external dependencies — builds with plain `gcc`

## Build

```bash
make
```

or directly:

```bash
gcc -O2 -Wall -o portscan portscan.c
```

## Usage

```bash
./portscan <host> <start_port> <end_port> [timeout_ms]
```

### Examples

```bash
# Scan localhost, ports 1-1024, default 300ms timeout
./portscan 127.0.0.1 1 1024

# Scan a remote host with a custom 500ms timeout
./portscan scanme.nmap.org 20 100 500
```

### Sample output

```
Scanning 127.0.0.1 (127.0.0.1), ports 1-100 (timeout 100 ms)
-----------------------------------------------------
Port    22/tcp  OPEN   (ssh)
Port    80/tcp  OPEN   (http)
-----------------------------------------------------
Scan complete. 2 open port(s) found.
```

## How it works

1. Resolves the target hostname to an IPv4 address with `getaddrinfo`.
2. For each port in the range, opens a non-blocking socket and calls `connect()`.
3. Uses `select()` to wait (up to the timeout) for the connection to complete.
4. Checks `SO_ERROR` on the socket to determine whether the port is open.

This is a **connect scan**, not a raw SYN scan, which is why it needs no
elevated privileges — the trade-off is that it's slower and more easily
logged by the target than a SYN scan would be.

## Legal / responsible use

Only scan hosts and networks that you own or have explicit permission to
test. Scanning systems without authorization may be illegal in your
jurisdiction. This tool is intended for learning, personal lab use, and
authorized security assessments.

## Roadmap / ideas

- Multi-threaded or `epoll`-based scanning for faster large-range scans
- IPv6 support
- UDP scanning
- Banner grabbing on open ports
- JSON/CSV output

## Screenshot

![portscan demo](docs/screenshot.png)

## License

MIT — see [LICENSE](LICENSE).
