#define _WIN32_WINNT 0x0600
#include <winsock2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <ws2tcpip.h>
#include <stdint.h>

#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "icmp.lib")
#pragma comment(lib, "ws2_32.lib")

#define MAX_IPS 1024
#define TIMEOUT 1000
#define REFRESH_INTERVAL 4000

typedef struct {
    char ip[32];
    char status[16];
    int ms;
} IPStatus;

DWORD WINAPI ping_thread(LPVOID param);

IPStatus ip_statuses[MAX_IPS];
int ip_count = 0;
int keep_running = 1;
volatile int status_changed = 0;
CRITICAL_SECTION cs;

void set_color(const char* status) {
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    if (strcmp(status, "Online") == 0)
        SetConsoleTextAttribute(h, FOREGROUND_GREEN | FOREGROUND_INTENSITY);
    else if (strcmp(status, "DDoS") == 0)
        SetConsoleTextAttribute(h, FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_INTENSITY);
    else if (strcmp(status, "Offline") == 0)
        SetConsoleTextAttribute(h, FOREGROUND_RED | FOREGROUND_INTENSITY);
    else if (strcmp(status, "Checking") == 0)
        SetConsoleTextAttribute(h, FOREGROUND_GREEN | FOREGROUND_BLUE | FOREGROUND_INTENSITY);
    else
        SetConsoleTextAttribute(h, FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE);
}

void set_aqua() {
    SetConsoleTextAttribute(GetStdHandle(STD_OUTPUT_HANDLE), FOREGROUND_GREEN | FOREGROUND_BLUE | FOREGROUND_INTENSITY);
}

void set_white() {
    SetConsoleTextAttribute(GetStdHandle(STD_OUTPUT_HANDLE), FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE);
}

void reset_color() {
    set_white();
}

void print_statuses() {
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    CONSOLE_SCREEN_BUFFER_INFO csbi;
    GetConsoleScreenBufferInfo(h, &csbi);

    DWORD written;
    COORD topLeft = {0, 0};
    DWORD consoleSize = csbi.dwSize.X * csbi.dwSize.Y;

    FillConsoleOutputCharacter(h, ' ', consoleSize, topLeft, &written);
    FillConsoleOutputAttribute(h, csbi.wAttributes, consoleSize, topLeft, &written);
    SetConsoleCursorPosition(h, topLeft);

    set_aqua();
    printf("[*] Rhino's Multi-IP Monitor v1.2 [*]\n\n");
    reset_color();
    printf("Live Network Status:\n\n");

    int cols = csbi.dwSize.X;
    int entry_width = 30;
    int per_row = cols / entry_width;
    if (per_row < 1) per_row = 1;

    EnterCriticalSection(&cs);
    for (int r = 0; r < (ip_count + per_row - 1) / per_row; r++) {
        for (int c = 0; c < per_row; c++) {
            int i = c * ((ip_count + per_row - 1) / per_row) + r;
            if (i < ip_count) {
                IPStatus* s = &ip_statuses[i];

                set_color(s->status);
                if (strcmp(s->status, "Online") == 0) {
                    printf("[ONLINE]  ");
                    set_white();
                    printf("%-15s ", s->ip);
                    set_white();
                    printf("[%4dms] ", s->ms);
                }
                else if (strcmp(s->status, "DDoS") == 0) {
                    printf("[DDOS]    ");
                    set_white();
                    printf("%-15s ", s->ip);
                    set_white();
                    printf("[%4dms] ", s->ms);
                }
                else if (strcmp(s->status, "Offline") == 0) {
                    printf("[OFFLINE] ");
                    set_white();
                    printf("%-15s ", s->ip);
                    set_white();
                    printf("[----] ");
                }
                else {
                    printf("[CHECKING]");
                    set_white();
                    printf("%-15s ", s->ip);
                    set_white();
                    printf("[----] ");
                }
                reset_color();
            }
        }
        printf("\n");
    }
    LeaveCriticalSection(&cs);
}

DWORD WINAPI ping_thread(LPVOID param) {
    IPStatus* s = (IPStatus*)param;
    HANDLE hIcmp = IcmpCreateFile();
    char reply_buf[sizeof(ICMP_ECHO_REPLY) + 32];
    DWORD reply_size = sizeof(reply_buf);

    while (keep_running) {
        IPAddr ip = inet_addr(s->ip);
        DWORD start = GetTickCount();
        DWORD res = IcmpSendEcho(hIcmp, ip, NULL, 0, NULL, reply_buf, reply_size, TIMEOUT);
        DWORD end = GetTickCount();
        DWORD elapsed = end - start;

        EnterCriticalSection(&cs);
        int changed = 0;
        if (res) {
            if (elapsed > TIMEOUT) {
                if (strcmp(s->status, "DDoS") != 0) {
                    strcpy(s->status, "DDoS");
                    changed = 1;
                }
            } else {
                if (strcmp(s->status, "Online") != 0 || s->ms != (int)elapsed) {
                    strcpy(s->status, "Online");
                    s->ms = (int)elapsed;
                    changed = 1;
                }
            }
        } else {
            if (strcmp(s->status, "Offline") != 0) {
                strcpy(s->status, "Offline");
                s->ms = 0;
                changed = 1;
            }
        }
        if (changed) {
            status_changed = 1;
        }
        LeaveCriticalSection(&cs);
        Sleep(REFRESH_INTERVAL);
    }

    IcmpCloseHandle(hIcmp);
    return 0;
}

void generate_ips(const char* cidr) {
    int a, b, c, d, prefix;
    sscanf(cidr, "%d.%d.%d.%d/%d", &a, &b, &c, &d, &prefix);
    uint32_t ip = (a << 24) | (b << 16) | (c << 8) | d;
    uint32_t mask = 0xFFFFFFFF << (32 - prefix);
    uint32_t start = (ip & mask) + 1;
    uint32_t end = (ip | ~mask) - 1;

    ip_count = 0;
    for (uint32_t i = start; i <= end && ip_count < MAX_IPS; i++) {
        sprintf(ip_statuses[ip_count].ip, "%u.%u.%u.%u",
            (i >> 24) & 0xFF,
            (i >> 16) & 0xFF,
            (i >> 8) & 0xFF,
            i & 0xFF);
        strcpy(ip_statuses[ip_count].status, "Checking");
        ip_statuses[ip_count].ms = 0;
        ip_count++;
    }
}

void flashing_banner() {
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    const int colors[] = {
        FOREGROUND_RED | FOREGROUND_INTENSITY,
        FOREGROUND_GREEN | FOREGROUND_INTENSITY,
        FOREGROUND_BLUE | FOREGROUND_INTENSITY,
        FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_INTENSITY,
        FOREGROUND_GREEN | FOREGROUND_BLUE | FOREGROUND_INTENSITY
    };
    for (int i = 0; i < 5; i++) {
        SetConsoleTextAttribute(h, colors[i]);
        printf("\r[*] Rhino's Multi-IP Monitor v1.2 [*]");
        fflush(stdout);
        Sleep(200);
    }
    set_aqua();
    printf("\r[*] Rhino's Multi-IP Monitor v1.2 [*]\n");
    reset_color();
}

int main() {
    SetConsoleTitleA("Rhino is a God");
    InitializeCriticalSection(&cs);

    flashing_banner();
    printf("\n");

    set_white();
    printf("Example: 192.168.1.0/24 or 10.0.0.0/28\n\n");

    set_aqua();
    printf("Network Range: ");
    reset_color();

    char input[64];
    fgets(input, sizeof(input), stdin);
    input[strcspn(input, "\n")] = 0;

    generate_ips(input);
    if (ip_count == 0) {
        printf("Invalid CIDR or empty range.\n");
        return 1;
    }

    for (int i = 0; i < ip_count; i++) {
        CreateThread(NULL, 0, ping_thread, &ip_statuses[i], 0, NULL);
    }

    while (!GetAsyncKeyState(VK_ESCAPE)) {
        if (status_changed) {
            print_statuses();
            status_changed = 0;
        }
        Sleep(100);
    }

    keep_running = 0;
    DeleteCriticalSection(&cs);
    return 0;
}
