<div align="center">

<img src="res/cidr-256.png" width="116" alt="Multi-IP Monitor" />

# Multi-IP Monitor

**Live ping / TCP monitor for a whole IP range, right in the console.**
Give it a subnet and watch every host go up and down in real time.

![Platform](https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-0a0a12?style=flat-square)
![C99](https://img.shields.io/badge/C-99-00bfa5?style=flat-square&logo=c)
![Release](https://img.shields.io/github/v/release/udp241/Multi-IP-Monitor?style=flat-square&color=00bfa5)

[**Download**](https://github.com/udp241/Multi-IP-Monitor/releases/latest) · [Discord](https://discord.gg/icmp) · [Telegram](https://t.me/ncahq)

</div>

---

## Usage

```
cidr [range] [-p port] [-i seconds] [-t ms] [-a]
```

| Option | Description | Default |
|---|---|---|
| `range` | `192.168.1.0/24`, `10.0.0.1-10.0.0.50`, `10.0.0.1-50` or a single IP | asks for one |
| `-p <port>` | TCP connect check on this port instead of ICMP ping | ping |
| `-i <sec>` | Seconds between checks of each host | `4` |
| `-t <ms>` | Timeout per check | `1000` |
| `-a` | Only show hosts that are up | off |

Run it with no arguments and it asks for the range and port, same as the old version. Press **ESC** or **q** to stop.

```
cidr 192.168.1.0/24
cidr 10.0.0.0/24 -p 22
cidr 10.0.0.1-50 -a -i 2
```

```
  [*] Rhino's Multi-IP Monitor v2.0 [*]
  192.168.1.0/24  |  254 hosts  |  ICMP ping  |  every 4s  |  ESC to quit
  Online: 6   Offline: 248   00:01:12

  [ONLINE]  192.168.1.1        <1ms    [OFFLINE] 192.168.1.65       ----
  [OFFLINE] 192.168.1.2        ----    [OFFLINE] 192.168.1.66       ----
  [ONLINE]  192.168.1.3         4ms    [ONLINE]  192.168.1.67        2ms
  ...
```

Latency is green under 50 ms, yellow under 150 ms, orange above that.

## What's new in 2.0

- **One tool, two modes.** ICMP ping by default, or `-p <port>` for a TCP check (this replaces the separate TCP monitor).
- **No flicker.** The grid redraws in place on its own screen. Your console comes back as it was when you quit.
- **Worker pool.** It used to spawn a thread per IP. Now up to 256 workers share the range, so a full /20 (4094 hosts) is fine.
- **Accurate status.** A router replying "host unreachable" used to count as online. Ping times now come from the ICMP reply itself instead of the coarse system tick.
- **ESC only works in this window.** It used to read the key globally, so pressing ESC in any other app closed the monitor.
- **Ranges fixed.** `/31` and `/32` work, and so do dash ranges and single IPs. Bad input asks again instead of exiting.
- **Fits the window.** Columns follow the window width. When there are too many hosts to show, it tells you how many are hidden. `-a` shows just the live ones.

## Build

**MinGW:**
```
windres cidr.rc -O coff -o cidr.res
gcc cidr.c cidr.res -o cidr.exe -O2 -s -static -liphlpapi -lws2_32
```

**Visual Studio** (from the *x64 Native Tools Command Prompt*):
```
rc cidr.rc
cl /O2 cidr.c cidr.res /Fe:cidr.exe
```

**CMake:**
```
cmake -B build
cmake --build build --config Release
```

Only monitor networks you own or are allowed to test.

---

<div align="center">

Part of the **Rhino** tool family

[discord.gg/icmp](https://discord.gg/icmp) · [t.me/ncahq](https://t.me/ncahq) · Discord: **@wljt**

</div>
