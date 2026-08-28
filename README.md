# Sentinel — Defense Suite

A layered, defensive-only security monitoring system: honeypots trap
attackers, an IDS detects port scans, an auto-blocker firewalls
offending IPs, and a live dashboard shows everything happening in
real time.

**This system never attacks back.** It detects, logs, and blocks
locally — which is legal and standard defensive practice. Hacking
back / counter-attacking a remote system is illegal even in
self-defense, so this suite deliberately does not do that.

## Setup (on your Kali VM)

```bash
unzip sentinel-defense-suite.zip
cd sentinel
pip install flask scapy --break-system-packages
```

## Running each component

Open a separate terminal for each (or use tmux/screen):

**1. Dashboard** (view at http://localhost:5000)
```bash
cd dashboard
python3 app.py
```

**2. Auto-blocker** (start in dry-run first to see what it WOULD block)
```bash
cd blocker
python3 auto_blocker.py --dry-run
# once you trust it:
sudo python3 auto_blocker.py
```

**3. Honeypots**
```bash
cd honeypot
python3 fake_ssh.py --port 2222
python3 fake_http.py --port 8080
```

**4. IDS** — pick ONE based on your setup:
```bash
cd ids
# Fallback, no root needed, works anywhere:
python3 port_trap_listener.py

# Real packet-level scanner (needs root + a real NIC):
sudo python3 port_scan_ids.py --iface eth0
```

## Trapping real attackers on real ports (advanced)

Real SSH usually listens on port 22. To make the honeypot catch real
scan/brute-force traffic instead of a fake port:

1. Move your real SSH to another port first (edit `/etc/ssh/sshd_config`,
   change `Port 22` to e.g. `Port 2200`, restart sshd)
2. Then run the honeypot on the now-free port 22:
   ```bash
   sudo python3 fake_ssh.py --port 22
   ```

**Test this in an isolated lab/VM only** — never point the real-port
setup at a machine you can't afford to lock yourself out of.

## How the pieces connect

```
Honeypot / IDS  --detects-->  Logger (sentinel.db)
                                      |
                                      v
                              Auto-Blocker (polls DB every 5s)
                                      |
                          threshold crossed? --> ufw block
                                      |
                                      v
                                Dashboard (reads DB, shows live)
```

## Tuning

Edit these constants directly in the files:

- `blocker/auto_blocker.py`: `EVENT_THRESHOLD`, `TIME_WINDOW_MIN`
- `ids/port_trap_listener.py`: `PORT_THRESHOLD`, `TIME_WINDOW_SEC`, `DEFAULT_DECOY_PORTS`
- `ids/port_scan_ids.py`: `PORT_THRESHOLD`, `TIME_WINDOW_SEC`
