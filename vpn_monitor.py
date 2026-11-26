#!/usr/bin/env python3
"""VPN Connectivity Monitor: watch an OpenVPN tunnel on Linux and report drops.

Each check looks at four things:
  process  - is an openvpn process running?
  tunnel   - does the tunnel interface (tun0) exist and is it up?
  dns      - does a hostname resolve?
  reach    - can we open a TCP connection to a target host:port?

It logs every state change (DOWN / RESTORED with outage length) and prints a
troubleshooting hint for the first check that failed. Standard library only.
"""
import argparse
import logging
import os
import socket
import sys
import time
from datetime import datetime

SYS_NET = "/sys/class/net"
PROC = "/proc"

HINTS = {
    "process": "OpenVPN is not running. Start it: sudo systemctl start openvpn-client@<name> (or openvpn --config <file>.ovpn).",
    "tunnel": "OpenVPN runs but the tunnel interface is missing/down. Check `journalctl -u openvpn*` for TLS/auth errors.",
    "dns": "Tunnel is up but names don't resolve. Check /etc/resolv.conf and the DNS servers pushed by the VPN.",
    "reach": "DNS works but the target is unreachable. Check routes (`ip route`), the VPN server firewall, and the target port.",
}


def openvpn_running(proc: str = PROC) -> bool:
    for pid in filter(str.isdigit, os.listdir(proc)):
        try:
            with open(os.path.join(proc, pid, "comm")) as f:
                if f.read().strip() == "openvpn":
                    return True
        except OSError:  # process exited while we were looking
            continue
    return False


def tunnel_up(iface: str, sys_net: str = SYS_NET) -> bool:
    try:
        with open(os.path.join(sys_net, iface, "operstate")) as f:
            # tun devices report "unknown" while working: they have no carrier concept
            return f.read().strip() in ("up", "unknown")
    except OSError:
        return False


def dns_ok(name: str) -> bool:
    try:
        socket.getaddrinfo(name, None)
        return True
    except OSError:
        return False


def reachable(host: str, port: int, timeout: float = 3.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def check(args) -> dict:
    """Run the checks in order; later checks are skipped once one fails (they would fail for the same reason)."""
    steps = [
        ("process", lambda: openvpn_running(args.proc)),
        ("tunnel", lambda: tunnel_up(args.interface, args.sys_net)),
        ("dns", lambda: dns_ok(args.dns_name)),
        ("reach", lambda: reachable(args.host, args.port, args.timeout)),
    ]
    result = {}
    for name, fn in steps:
        if name in args.skip:
            continue
        result[name] = fn()
        if not result[name]:
            break
    return result


def first_failure(result: dict):
    return next((k for k, ok in result.items() if not ok), None)


def fmt(result: dict) -> str:
    return " ".join(f"{k}={'ok' if v else 'FAIL'}" for k, v in result.items())


def monitor(args, log) -> int:
    down_since = None
    while True:
        result = check(args)
        failed = first_failure(result)
        if failed and down_since is None:
            down_since = time.monotonic()
            log.warning("VPN DOWN (%s) %s", failed, fmt(result))
            log.warning("hint: %s", HINTS[failed])
        elif not failed and down_since is not None:
            log.info("VPN RESTORED after %.0fs %s", time.monotonic() - down_since, fmt(result))
            down_since = None
        elif args.verbose:
            log.info("%s %s", "DOWN" if failed else "OK", fmt(result))
        if args.once:
            if not failed and not args.verbose:
                log.info("VPN OK %s", fmt(result))
            return 1 if failed else 0
        time.sleep(args.interval)


def parse(argv=None):
    p = argparse.ArgumentParser(description="Monitor an OpenVPN tunnel and detect connection drops.")
    p.add_argument("-i", "--interface", default="tun0", help="tunnel interface (default tun0)")
    p.add_argument("--host", default="1.1.1.1", help="host to reach through the VPN (default 1.1.1.1)")
    p.add_argument("--port", type=int, default=443, help="TCP port on --host (default 443)")
    p.add_argument("--dns-name", default="example.com", help="hostname used for the DNS check")
    p.add_argument("--interval", type=float, default=10, help="seconds between checks (default 10)")
    p.add_argument("--timeout", type=float, default=3, help="TCP connect timeout in seconds")
    p.add_argument("--skip", nargs="*", default=[], choices=list(HINTS), help="checks to skip")
    p.add_argument("--once", action="store_true", help="check once; exit 0 if up, 1 if down (for cron/scripts)")
    p.add_argument("--log-file", help="also append log lines to this file")
    p.add_argument("-v", "--verbose", action="store_true", help="log every check, not only state changes")
    p.add_argument("--sys-net", default=SYS_NET, help=argparse.SUPPRESS)  # test hooks
    p.add_argument("--proc", default=PROC, help=argparse.SUPPRESS)
    return p.parse_args(argv)


def main(argv=None) -> int:
    args = parse(argv)
    handlers = [logging.StreamHandler(sys.stdout)]
    if args.log_file:
        handlers.append(logging.FileHandler(args.log_file))
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s", handlers=handlers)
    log = logging.getLogger("vpn-monitor")
    log.info("monitoring %s -> %s:%d every %ss (started %s)", args.interface, args.host, args.port,
             args.interval, datetime.now().isoformat(timespec="seconds"))
    try:
        return monitor(args, log)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
