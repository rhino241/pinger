#define WIN32_LEAN_AND_MEAN
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <conio.h>
#include <ctype.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "iphlpapi.lib")
#endif

#define CIDR_VERSION  "2.0"
#define CIDR_AUTHOR   "@wljt"
#define MAX_HOSTS     4096
#define MAX_WORKERS   256
#define ENTRY_W       34
#define HEADER_LINES  4

#ifndef ENABLE_VIRTUAL_TERMINAL_PROCESSING
#define ENABLE_VIRTUAL_TERMINAL_PROCESSING 0x0004
#endif

#define CYAN    "\x1b[38;5;87m"
#define GREEN   "\x1b[38;5;120m"
#define RED     "\x1b[38;5;203m"
#define YELLOW  "\x1b[38;5;221m"
#define BLUE    "\x1b[38;5;75m"
#define ORANGE  "\x1b[38;5;215m"
#define GRAY    "\x1b[38;5;245m"
#define RESET   "\x1b[0m"


static int parse_ipv4(const char *s, const char **end, uint32_t *out)
{
    uint32_t v = 0;
    int i;

    for (i = 0; i < 4; i++) {
        unsigned octet = 0;
        int digits = 0;

        if (!isdigit((unsigned char)*s))
            return 0;
        while (isdigit((unsigned char)*s)) {
            octet = octet * 10 + (unsigned)(*s - '0');
            s++;
            if (++digits > 3 || octet > 255)
                return 0;
        }
        v = (v << 8) | octet;
        if (i < 3) {
            if (*s != '.')
                return 0;
            s++;
        }
    }

    *out = v;
    if (end)
        *end = s;
    return 1;
}

static int parse_uint(const char *s, unsigned lo, unsigned hi, unsigned *out)
{
    unsigned v = 0;
    int digits = 0;

    if (!*s)
        return 0;
    for (; *s; s++) {
        if (!isdigit((unsigned char)*s) || ++digits > 5)
            return 0;
        v = v * 10 + (unsigned)(*s - '0');
    }
    if (v < lo || v > hi)
        return 0;
    *out = v;
    return 1;
}

static int parse_range(const char *in, uint32_t *first, uint32_t *last)
{
    char buf[64];
    const char *p;
    size_t len;
    uint32_t a, b;

    while (isspace((unsigned char)*in))
        in++;
    len = strlen(in);
    while (len && isspace((unsigned char)in[len - 1]))
        len--;
    if (len == 0 || len >= sizeof buf)
        return 0;
    memcpy(buf, in, len);
    buf[len] = '\0';

    if (!parse_ipv4(buf, &p, &a))
        return 0;

    if (*p == '\0') {
        *first = *last = a;
        return 1;
    }

    if (*p == '/') {
        unsigned prefix;
        uint32_t mask, net, bcast;

        if (!parse_uint(p + 1, 0, 32, &prefix))
            return 0;
        mask = prefix ? 0xFFFFFFFFu << (32 - prefix) : 0;
        net = a & mask;
        bcast = net | ~mask;
        if (prefix >= 31) {
            *first = net;
            *last = bcast;
        } else {
            *first = net + 1;
            *last = bcast - 1;
        }
        return 1;
    }

    if (*p == '-') {
        const char *q;
        unsigned octet;

        p++;
        if (parse_ipv4(p, &q, &b) && *q == '\0') {
        } else if (parse_uint(p, 0, 255, &octet)) {
            b = (a & 0xFFFFFF00u) | octet;
        } else {
            return 0;
        }
        if (b < a)
            return 0;
        *first = a;
        *last = b;
        return 1;
    }

    return 0;
}

static void fmt_ipv4(uint32_t a, char *out, size_t n)
{
    snprintf(out, n, "%u.%u.%u.%u",
             (unsigned)(a >> 24) & 0xFF, (unsigned)(a >> 16) & 0xFF,
             (unsigned)(a >> 8) & 0xFF, (unsigned)a & 0xFF);
}


typedef struct {
    uint32_t      addr;
    volatile LONG up;
    volatile LONG ms;
} Host;

static Host *g_hosts;
static int   g_count;
static int   g_workers;
static int   g_port;
static int   g_interval = 4000;
static int   g_timeout = 1000;
static int   g_only_up;
static char  g_range[64];

static volatile LONG g_running = 1;
static volatile LONG g_dirty = 1;
static HANDLE        g_out;
static LARGE_INTEGER g_freq;


static int probe_icmp(HANDLE icmp, uint32_t addr, int *ms)
{
    static const char payload[] = "abcdefghijklmnopqrstuvwabcdefghi";
    ULONG_PTR reply[(sizeof(ICMP_ECHO_REPLY) + 128) / sizeof(ULONG_PTR)];
    PICMP_ECHO_REPLY r = (PICMP_ECHO_REPLY)reply;

    if (IcmpSendEcho(icmp, htonl(addr), (LPVOID)payload, (WORD)(sizeof payload - 1),
                     NULL, reply, sizeof reply, (DWORD)g_timeout) == 0)
        return 0;

    /* host unreachable replies still count, so check the status */
    if (r->Status != IP_SUCCESS)
        return 0;

    *ms = (int)r->RoundTripTime;
    return 1;
}

static int probe_tcp(uint32_t addr, int *ms)
{
    struct sockaddr_in sa;
    struct timeval tv;
    LARGE_INTEGER t0, t1;
    fd_set wr, ex;
    u_long nb = 1;
    SOCKET s;
    int up = 0, err = 0, elen = sizeof err;

    s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET)
        return 0;
    ioctlsocket(s, FIONBIO, &nb);

    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((u_short)g_port);
    sa.sin_addr.s_addr = htonl(addr);

    QueryPerformanceCounter(&t0);
    if (connect(s, (struct sockaddr *)&sa, sizeof sa) == 0) {
        up = 1;
    } else if (WSAGetLastError() == WSAEWOULDBLOCK) {
        FD_ZERO(&wr);
        FD_SET(s, &wr);
        FD_ZERO(&ex);
        FD_SET(s, &ex);
        tv.tv_sec = g_timeout / 1000;
        tv.tv_usec = (g_timeout % 1000) * 1000;
        if (select(0, NULL, &wr, &ex, &tv) > 0 && FD_ISSET(s, &wr) &&
            getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&err, &elen) == 0 && err == 0)
            up = 1;
    }
    QueryPerformanceCounter(&t1);

    if (up) {
        /* reset on close so a big range doesn't pile up TIME_WAIT sockets */
        struct linger lg = { 1, 0 };
        setsockopt(s, SOL_SOCKET, SO_LINGER, (const char *)&lg, sizeof lg);
        *ms = (int)((t1.QuadPart - t0.QuadPart) * 1000 / g_freq.QuadPart);
    }
    closesocket(s);
    return up;
}

static DWORD WINAPI worker(LPVOID arg)
{
    int id = (int)(INT_PTR)arg;
    HANDLE icmp = INVALID_HANDLE_VALUE;

    if (!g_port) {
        icmp = IcmpCreateFile();
        if (icmp == INVALID_HANDLE_VALUE)
            return 1;
    }

    while (g_running) {
        ULONGLONG start = GetTickCount64();
        int i;

        for (i = id; i < g_count && g_running; i += g_workers) {
            Host *h = &g_hosts[i];
            int ms = 0;
            int up = g_port ? probe_tcp(h->addr, &ms) : probe_icmp(icmp, h->addr, &ms);

            if (h->up != up || h->ms != ms) {
                InterlockedExchange(&h->ms, ms);
                InterlockedExchange(&h->up, up);
                InterlockedExchange(&g_dirty, 1);
            }
        }

        while (g_running && GetTickCount64() - start < (ULONGLONG)g_interval)
            Sleep(50);
    }

    if (icmp != INVALID_HANDLE_VALUE)
        IcmpCloseHandle(icmp);
    return 0;
}


typedef struct {
    char  *data;
    size_t len;
    size_t cap;
} Buf;

static void bput(Buf *b, const char *s, size_t n)
{
    if (b->len + n + 1 > b->cap) {
        size_t cap = b->cap ? b->cap : 16384;
        char *p;
        while (cap < b->len + n + 1)
            cap *= 2;
        p = realloc(b->data, cap);
        if (!p)
            return;
        b->data = p;
        b->cap = cap;
    }
    memcpy(b->data + b->len, s, n);
    b->len += n;
    b->data[b->len] = '\0';
}

static void bprintf(Buf *b, const char *fmt, ...)
{
    char tmp[512];
    va_list ap;
    int n;

    va_start(ap, fmt);
    n = vsnprintf(tmp, sizeof tmp, fmt, ap);
    va_end(ap);
    if (n > 0)
        bput(b, tmp, n < (int)sizeof tmp ? (size_t)n : sizeof tmp - 1);
}

static void draw_entry(Buf *f, const Host *h)
{
    char ip[16], ms[16];
    LONG up = h->up, t = h->ms;

    fmt_ipv4(h->addr, ip, sizeof ip);
    if (up) {
        const char *mc = t < 50 ? GREEN : t < 150 ? YELLOW : ORANGE;
        if (t < 1)
            snprintf(ms, sizeof ms, "<1ms");
        else
            snprintf(ms, sizeof ms, "%ldms", (long)t);
        bprintf(f, GREEN "%-9s" RESET " %-15s %s%6s" RESET "  ",
                g_port ? "[OPEN]" : "[ONLINE]", ip, mc, ms);
    } else {
        bprintf(f, RED "%-9s" RESET " " GRAY "%-15s %6s" RESET "  ",
                g_port ? "[CLOSED]" : "[OFFLINE]", ip, "----");
    }
}

static void window_size(int *cols, int *rows)
{
    CONSOLE_SCREEN_BUFFER_INFO csbi;

    *cols = 80;
    *rows = 25;
    if (GetConsoleScreenBufferInfo(g_out, &csbi)) {
        *cols = csbi.srWindow.Right - csbi.srWindow.Left + 1;
        *rows = csbi.srWindow.Bottom - csbi.srWindow.Top + 1;
    }
}

static int count_up(void)
{
    int i, up = 0;
    for (i = 0; i < g_count; i++)
        up += g_hosts[i].up != 0;
    return up;
}

static void render(ULONGLONG started)
{
    static Buf f;
    static int *vis;
    int cols, rows, per_row, avail, shown, grid_rows, nvis = 0, up = 0, r, c, i;
    unsigned secs = (unsigned)((GetTickCount64() - started) / 1000);
    DWORD written;

    if (!vis) {
        vis = malloc((size_t)g_count * sizeof *vis);
        if (!vis)
            return;
    }
    for (i = 0; i < g_count; i++) {
        int is_up = g_hosts[i].up != 0;
        up += is_up;
        if (!g_only_up || is_up)
            vis[nvis++] = i;
    }

    window_size(&cols, &rows);
    f.len = 0;
    bput(&f, "\x1b[H", 3);

    bprintf(&f, "  " CYAN "[*] Rhino's Multi-IP Monitor v" CIDR_VERSION " [*]" RESET "\x1b[K\r\n");
    if (g_port)
        bprintf(&f, "  " YELLOW "%s" RESET GRAY "  |  %d hosts  |  TCP port %d  |  every %ds  |  ESC to quit" RESET "\x1b[K\r\n",
                g_range, g_count, g_port, g_interval / 1000);
    else
        bprintf(&f, "  " YELLOW "%s" RESET GRAY "  |  %d hosts  |  ICMP ping  |  every %ds  |  ESC to quit" RESET "\x1b[K\r\n",
                g_range, g_count, g_interval / 1000);
    bprintf(&f, "  " GREEN "%s: %d" RESET "   " RED "%s: %d" RESET "   " GRAY "%02u:%02u:%02u" RESET "\x1b[K\r\n",
            g_port ? "Open" : "Online", up, g_port ? "Closed" : "Offline", g_count - up,
            secs / 3600, (secs / 60) % 60, secs % 60);
    bput(&f, "\x1b[K\r\n", 5);

    per_row = (cols - 2) / ENTRY_W;
    if (per_row < 1)
        per_row = 1;
    avail = rows - HEADER_LINES - 1;
    if (avail < 0)
        avail = 0;
    shown = nvis < avail * per_row ? nvis : avail * per_row;
    grid_rows = (shown + per_row - 1) / per_row;

    for (r = 0; r < grid_rows; r++) {
        bput(&f, "  ", 2);
        for (c = 0; c < per_row; c++) {
            int k = c * grid_rows + r;
            if (k >= shown)
                break;
            draw_entry(&f, &g_hosts[vis[k]]);
        }
        bput(&f, "\x1b[K\r\n", 5);
    }

    if (shown < nvis)
        bprintf(&f, "  " GRAY "+%d more - make the window bigger%s" RESET,
                nvis - shown, g_only_up ? "" : " or run with -a");
    else if (nvis == 0 && g_only_up)
        bprintf(&f, "  " GRAY "nothing up yet" RESET);
    bput(&f, "\x1b[K\x1b[J", 6);

    WriteConsoleA(g_out, f.data, (DWORD)f.len, &written, NULL);
}


static BOOL WINAPI on_ctrl(DWORD type)
{
    (void)type;
    InterlockedExchange(&g_running, 0);
    return TRUE;
}

static int console_init(void)
{
    DWORD mode = 0;

    g_out = GetStdHandle(STD_OUTPUT_HANDLE);
    if (!GetConsoleMode(g_out, &mode) ||
        !SetConsoleMode(g_out, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING))
        return 0;
    SetConsoleTitleA("Rhino is a God");
    return 1;
}

static void flashing_banner(void)
{
    static const char *cycle[] = { RED, GREEN, BLUE, YELLOW, CYAN };
    int i;

    printf("\n");
    for (i = 0; i < 5; i++) {
        printf("\r  %s[*] Rhino's Multi-IP Monitor v" CIDR_VERSION " [*]" RESET, cycle[i]);
        fflush(stdout);
        Sleep(200);
    }
    printf("\r  " CYAN "[*] Rhino's Multi-IP Monitor v" CIDR_VERSION " [*]" RESET "\n");
    printf("  " GRAY "cidr v" CIDR_VERSION " - Copyright (c) 2026 " CIDR_AUTHOR RESET "\n\n");
    fflush(stdout);
}

static void usage(void)
{
    printf("  usage: cidr [range] [-p port] [-i seconds] [-t ms] [-a]\n\n"
           "    range       192.168.1.0/24, 10.0.0.1-10.0.0.50, 10.0.0.1-50 or one IP\n"
           "    -p <port>   TCP connect check on this port instead of ping\n"
           "    -i <sec>    seconds between checks of each host (default 4)\n"
           "    -t <ms>     timeout per check in ms (default 1000)\n"
           "    -a          only show hosts that are up\n\n"
           "  With no range it asks for one. ESC or q quits.\n\n");
}

static int prompt(const char *label, char *out, size_t n)
{
    printf("  " CYAN "%s" RESET, label);
    fflush(stdout);
    if (!fgets(out, (int)n, stdin))
        return 0;
    out[strcspn(out, "\r\n")] = '\0';
    return 1;
}

static int fail(const char *msg)
{
    printf("  " RED "[!] %s" RESET "\n\n", msg);
    fflush(stdout);
    return 1;
}


int main(int argc, char **argv)
{
    const char *range_arg = NULL;
    char line[128];
    uint32_t first = 0, last = 0;
    uint64_t total;
    unsigned v;
    int i, port_given = 0, cols, rows, last_cols = 0, last_rows = 0, up;
    ULONGLONG started, last_draw = 0;
    unsigned secs;
    WSADATA wsa;

    if (!console_init()) {
        fprintf(stderr, "cidr needs a Windows 10 or newer console\n");
        return 1;
    }

    for (i = 1; i < argc; i++) {
        const char *a = argv[i];

        if (!strcmp(a, "-h") || !strcmp(a, "--help") || !strcmp(a, "/?")) {
            flashing_banner();
            usage();
            return 0;
        } else if (!strcmp(a, "-a")) {
            g_only_up = 1;
        } else if (!strcmp(a, "-p") || !strcmp(a, "-i") || !strcmp(a, "-t")) {
            if (i + 1 >= argc)
                return fail("missing value after option (try -h)");
            if (a[1] == 'p') {
                if (!parse_uint(argv[++i], 1, 65535, &v))
                    return fail("port must be 1-65535");
                g_port = (int)v;
                port_given = 1;
            } else if (a[1] == 'i') {
                if (!parse_uint(argv[++i], 1, 3600, &v))
                    return fail("interval must be 1-3600 seconds");
                g_interval = (int)v * 1000;
            } else {
                if (!parse_uint(argv[++i], 100, 10000, &v))
                    return fail("timeout must be 100-10000 ms");
                g_timeout = (int)v;
            }
        } else if (a[0] == '-') {
            printf("  " RED "[!] unknown option %s (try -h)" RESET "\n", a);
            return 1;
        } else if (!range_arg) {
            range_arg = a;
        } else {
            return fail("only one range at a time");
        }
    }

    flashing_banner();

    if (range_arg) {
        if (!parse_range(range_arg, &first, &last))
            return fail("couldn't read that range (try -h)");
        snprintf(g_range, sizeof g_range, "%s", range_arg);
    } else {
        printf("  " GRAY "Example: 192.168.1.0/24, 10.0.0.1-50 or 8.8.8.8" RESET "\n\n");
        for (;;) {
            if (!prompt("Network Range: ", line, sizeof line))
                return 1;
            if (parse_range(line, &first, &last))
                break;
            printf("  " RED "[!] Invalid range" RESET "\n");
        }
        snprintf(g_range, sizeof g_range, "%s", line);

        if (!port_given) {
            for (;;) {
                if (!prompt("Target Port (blank = ping): ", line, sizeof line))
                    return 1;
                if (!line[0])
                    break;
                if (parse_uint(line, 1, 65535, &v)) {
                    g_port = (int)v;
                    break;
                }
                printf("  " RED "[!] Port must be 1-65535" RESET "\n");
            }
        }
    }

    total = (uint64_t)last - first + 1;
    if (total > MAX_HOSTS) {
        printf("  " RED "[!] That's %lu hosts. The limit is %d (a /20)." RESET "\n\n",
               (unsigned long)total, MAX_HOSTS);
        return 1;
    }

    g_count = (int)total;
    g_hosts = calloc((size_t)g_count, sizeof *g_hosts);
    if (!g_hosts)
        return fail("out of memory");
    for (i = 0; i < g_count; i++)
        g_hosts[i].addr = first + (uint32_t)i;

    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
        return fail("WSAStartup failed");
    QueryPerformanceFrequency(&g_freq);

    g_workers = g_count < MAX_WORKERS ? g_count : MAX_WORKERS;
    for (i = 0; i < g_workers; i++) {
        HANDLE t = CreateThread(NULL, 0, worker, (LPVOID)(INT_PTR)i, 0, NULL);
        if (!t) {
            g_workers = i;
            break;
        }
        CloseHandle(t);
    }
    if (g_workers == 0)
        return fail("couldn't start worker threads");

    SetConsoleCtrlHandler(on_ctrl, TRUE);

    printf("\x1b[?1049h\x1b[?25l\x1b[?7l\x1b[2J");
    fflush(stdout);

    started = GetTickCount64();
    while (g_running) {
        ULONGLONG now;

        if (_kbhit()) {
            int ch = _getch();
            if (ch == 27 || ch == 'q' || ch == 'Q')
                break;
            if (ch == 0 || ch == 0xE0)
                _getch();
        }

        window_size(&cols, &rows);
        now = GetTickCount64();
        if (InterlockedExchange(&g_dirty, 0) || now - last_draw >= 1000 ||
            cols != last_cols || rows != last_rows) {
            render(started);
            last_draw = now;
            last_cols = cols;
            last_rows = rows;
        }
        Sleep(50);
    }
    InterlockedExchange(&g_running, 0);

    printf("\x1b[?7h\x1b[?25h\x1b[?1049l");
    secs = (unsigned)((GetTickCount64() - started) / 1000);
    up = count_up();
    printf("  " GRAY "Stopped after %02u:%02u:%02u - " RESET
           GREEN "%d %s" RESET GRAY ", " RESET RED "%d %s" RESET "\n\n",
           secs / 3600, (secs / 60) % 60, secs % 60,
           up, g_port ? "open" : "online", g_count - up, g_port ? "closed" : "offline");
    fflush(stdout);

    WSACleanup();
    return 0;
}
