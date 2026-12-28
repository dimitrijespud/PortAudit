# PortAudit (`pau`)

A lightweight, zero-dependency Python 3 diagnostic CLI for Linux that correlates **listening sockets (`ss -tulpnH`)** with **firewall rules (`ufw`, `firewalld`, `nftables`)** to show **effective port exposure** and detect **baseline drift**.

`ss` does not know your firewall rules, and `ufw status` does not know whether anything is actually listening. `pau` intersects both layers into one clean table and flags unexpected or high-risk exposure immediately.

## Features

- **Zero Python dependencies** — Python 3.10+ standard library only (no `pip install`).
- **Bind-scope classification** — distinguishes `loopback`, `multicast`, `lan` (including interface-scoped binds like `0.0.0.0%virbr0`), and `any` (`0.0.0.0`, `::`, `*`).
- **`/proc/<pid>` enrichment** — resolves owning user, `systemd` `.service` unit, and truncated command line.
- **Multi-backend firewall parsing** — parses `ufw status verbose`, `firewall-cmd --list-all`, and `nft list ruleset` (reporting `unknown-fw` honestly when run without `sudo` instead of falsely assuming inactive).
- **High-risk port flagging** — highlights exposed FTP, Telnet, rpcbind, SMB, NFS, Docker API (`2375`), MySQL, RDP, PostgreSQL, VNC, Redis, Elasticsearch, Memcached, and MongoDB listeners.
- **JSON baseline drift detection (`snapshot` / `diff`)** — catches newly added ports, removed ports, escalated exposure (`local-only` -> `exposed`), process swaps, and firewall policy drift.
- **Linux `man` page & JSON output** — includes `man pau` (`man portaudit`) and `--json` on every subcommand.

## Quick Install

```bash
git clone https://github.com/dimitrijespud/PortAudit.git
cd PortAudit
./install.sh
```

Installs `~/.local/bin/pau` (primary), `~/.local/bin/portaudit` (alias), and `man pau` / `man portaudit` into `~/.local/share/man/man1/`.

## Usage

```bash
# Full effective exposure report (default; use sudo for firewall rules & root PIDs)
sudo pau
pau scan --no-loopback --no-multicast

# Show only exposed, CIDR-restricted, or firewall-unverified sockets
sudo pau exposed --tcp

# Inspect detected firewall backend, policy, and parsed incoming rules
sudo pau firewall

# Save a baseline and check for drift later
sudo pau snapshot --label hardened
sudo pau diff

# Machine-readable JSON output
sudo pau scan --json
```

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT License — see [LICENSE](LICENSE).
