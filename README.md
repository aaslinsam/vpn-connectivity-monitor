# VPN Connectivity Monitor

A small Python tool that watches an OpenVPN tunnel on Linux, detects connection drops, and tells you which layer broke.

Every check runs four steps in order and stops at the first failure:

| Check | What it verifies |
|---|---|
| `process` | an `openvpn` process is running (`/proc`) |
| `tunnel` | the tunnel interface (`tun0`) exists and is up (`/sys/class/net`) |
| `dns` | a hostname resolves |
| `reach` | a TCP connection to the target `host:port` succeeds |

It logs state changes only (`VPN DOWN` / `VPN RESTORED after Ns`) and prints a troubleshooting hint for the failed step.
Python 3.8+ standard library, no dependencies.

## Usage

```bash
# continuous monitoring, check every 10 s
python3 vpn_monitor.py -i tun0 --host 10.8.0.1 --port 22

# one-shot check for cron or scripts: exit 0 = up, 1 = down
python3 vpn_monitor.py --once || echo "VPN is down"

# log to a file as well, and log every check
python3 vpn_monitor.py --log-file vpn.log -v
```

Example output:

```
2026-11-27 10:02:11 WARNING VPN DOWN (tunnel) process=ok tunnel=FAIL
2026-11-27 10:02:11 WARNING hint: OpenVPN runs but the tunnel interface is missing/down. Check `journalctl -u openvpn*` for TLS/auth errors.
2026-11-27 10:03:41 INFO VPN RESTORED after 90s process=ok tunnel=ok dns=ok reach=ok
```

Options: `--interface`, `--host`, `--port`, `--dns-name`, `--interval`, `--timeout`, `--skip process|tunnel|dns|reach`, `--once`, `--log-file`, `-v`.

## Tests

```bash
python3 -m unittest -v
```

The tests use a fake `/proc` and `/sys/class/net` plus a local TCP listener, so they run anywhere without a VPN.
