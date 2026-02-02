# Multi-IP Monitor

Windows console tool that pings every host in a CIDR range and shows which ones answer.

## Build
```
gcc cidr.c -o cidr.exe -liphlpapi -lws2_32
```

Prebuilt `cidr.exe` is on the [Releases](https://github.com/udp241/Multi-IP-Monitor/releases) page.

## Usage
Run `cidr.exe`, enter a range like `192.168.1.0/24`, and press ESC to stop monitoring.
