/*
 * portscan.c - Simple TCP connect() port scanner for Linux
 *
 * Usage:
 *   ./portscan <host> <start_port> <end_port> [timeout_ms]
 *
 * Example:
 *   ./portscan 127.0.0.1 1 1024
 *   ./portscan scanme.nmap.org 20 100 500
 *
 * Notes:
 *   - Uses non-blocking connect() + select() so each attempt times out
 *     quickly instead of hanging on filtered ports.
 *   - No root privileges required (this is a "connect scan", not a SYN scan).
 *   - Only scan hosts/networks you own or have explicit permission to test.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <sys/time.h>

#define DEFAULT_TIMEOUT_MS 300

static int resolve_host(const char *host, struct in_addr *out_addr) {
    struct addrinfo hints, *res;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    if (getaddrinfo(host, NULL, &hints, &res) != 0) {
        return -1;
    }

    struct sockaddr_in *sa = (struct sockaddr_in *)res->ai_addr;
    *out_addr = sa->sin_addr;
    freeaddrinfo(res);
    return 0;
}

/* Returns 1 if open, 0 if closed/filtered/error */
static int scan_port(struct in_addr addr, int port, int timeout_ms) {
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) {
        return 0;
    }

    /* Set non-blocking so connect() returns immediately */
    int flags = fcntl(sock, F_GETFL, 0);
    fcntl(sock, F_SETFL, flags | O_NONBLOCK);

    struct sockaddr_in target;
    memset(&target, 0, sizeof(target));
    target.sin_family = AF_INET;
    target.sin_port = htons(port);
    target.sin_addr = addr;

    int result = connect(sock, (struct sockaddr *)&target, sizeof(target));

    if (result < 0 && errno != EINPROGRESS) {
        close(sock);
        return 0;
    }

    if (result == 0) {
        /* Connected immediately */
        close(sock);
        return 1;
    }

    /* Wait for the connection attempt to complete */
    fd_set writefds;
    FD_ZERO(&writefds);
    FD_SET(sock, &writefds);

    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;

    int sel = select(sock + 1, NULL, &writefds, NULL, &tv);
    int is_open = 0;

    if (sel > 0 && FD_ISSET(sock, &writefds)) {
        int so_error = 0;
        socklen_t len = sizeof(so_error);
        getsockopt(sock, SOL_SOCKET, SO_ERROR, &so_error, &len);
        if (so_error == 0) {
            is_open = 1;
        }
    }

    close(sock);
    return is_open;
}

static const char *guess_service(int port) {
    switch (port) {
        case 21:   return "ftp";
        case 22:   return "ssh";
        case 23:   return "telnet";
        case 25:   return "smtp";
        case 53:   return "dns";
        case 80:   return "http";
        case 110:  return "pop3";
        case 143:  return "imap";
        case 443:  return "https";
        case 3306: return "mysql";
        case 3389: return "rdp";
        case 5432: return "postgresql";
        case 6379: return "redis";
        case 8080: return "http-alt";
        default:   return "";
    }
}

int main(int argc, char *argv[]) {
    if (argc < 4) {
        fprintf(stderr, "Usage: %s <host> <start_port> <end_port> [timeout_ms]\n", argv[0]);
        fprintf(stderr, "Example: %s 127.0.0.1 1 1024\n", argv[0]);
        return 1;
    }

    const char *host = argv[1];
    int start_port = atoi(argv[2]);
    int end_port = atoi(argv[3]);
    int timeout_ms = (argc >= 5) ? atoi(argv[4]) : DEFAULT_TIMEOUT_MS;

    if (start_port < 1 || end_port > 65535 || start_port > end_port) {
        fprintf(stderr, "Error: ports must be in range 1-65535 and start <= end\n");
        return 1;
    }

    struct in_addr addr;
    if (resolve_host(host, &addr) != 0) {
        fprintf(stderr, "Error: could not resolve host '%s'\n", host);
        return 1;
    }

    printf("Scanning %s (%s), ports %d-%d (timeout %d ms)\n",
           host, inet_ntoa(addr), start_port, end_port, timeout_ms);
    printf("-----------------------------------------------------\n");

    int open_count = 0;
    for (int port = start_port; port <= end_port; port++) {
        if (scan_port(addr, port, timeout_ms)) {
            const char *svc = guess_service(port);
            if (svc[0] != '\0') {
                printf("Port %5d/tcp  OPEN   (%s)\n", port, svc);
            } else {
                printf("Port %5d/tcp  OPEN\n", port);
            }
            open_count++;
        }
    }

    printf("-----------------------------------------------------\n");
    printf("Scan complete. %d open port(s) found.\n", open_count);

    return 0;
}
