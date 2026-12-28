# PortAudit (`pau`) — User Manual

PortAudit is a lightweight, zero-dependency Python 3 diagnostic CLI for Linux that correlates listening TCP/UDP sockets (`ss -tulpnH`) with active firewall rules (`ufw`, `firewalld`, or `nftables`) to calculate the effective network exposure of every port and detect configuration drift against a saved JSON baseline. Its primary short command is `pau`, with `portaudit` installed as an alias.

## 1. Overview and Architecture

Standard Linux tools split visibility across two separate commands: `ss` shows sockets without firewall policy, while `ufw`/`firewalld`/`nft` show rules without knowing which services are listening. PortAudit intersects both layers:

| Layer | Implementation | What It Detects |
| :--- | :--- | :--- |
| Listening Sockets | `ss -tulpnH` | TCP/UDP endpoints, IPv4/IPv6 zones, wildcard binds, PIDs |
| Process Enrichment | `/proc/<pid>/cgroup`, `cmdline`, `stat` | Owning user, `systemd` `.service` unit, truncated command |
| Bind-Scope Classification | `ipaddress` stdlib | `loopback`, `multicast`, `lan` (incl. `%iface` binds), `any` |
| Firewall Inspection | `ufw status verbose`, `firewall-cmd --list-all`, `nft list ruleset` | Backend, active/inactive state, default incoming policy, ordered rules |
| Exposure Correlation | `evaluate_port_exposure` | `EXPOSED`, `RESTRICTED`, `BLOCKED`, `LOCAL`, `MULTICAST`, `UNKNOWN` |
| Baseline Drift | JSON snapshots in `~/.local/share/portaudit/baselines` | Added/removed ports, escalated exposure, process swaps, firewall drift |

PortAudit uses only the Python 3.10+ standard library. No `pip install` is required.

## 2. Installation and System Links

Run the installer script from the `PortAudit` directory:

```bash
cd PortAudit
./install.sh
```

The installer creates the following symlinks (no `sudo` required):

| Installed Path | Purpose |
| :--- | :--- |
| `~/.local/bin/pau` | Primary short CLI command |
| `~/.local/bin/portaudit` | Full-name alias pointing to the same script |
| `~/.local/share/man/man1/pau.1` | Linux manual page (`man pau`) |
| `~/.local/share/man/man1/portaudit.1` | Linux manual page alias (`man portaudit`) |

## 3. Command Reference

Running `pau` without arguments defaults to `pau scan`. Every subcommand supports `--json`.

| Command | Summary |
| :--- | :--- |
| `pau [scan] [options]` | Full audit of firewall state, all listening sockets, effective exposure, and diagnoses. |
| `pau exposed [--tcp] [--udp] [--json]` | Filter output to `exposed`, `restricted`, and `unknown-fw` sockets only. |
| `pau firewall [--json]` | Inspect detected firewall backend, default incoming policy, and parsed incoming rules. |
| `pau snapshot [--label NAME] [--data-dir DIR] [--json]` | Save a JSON baseline snapshot of current sockets and firewall state. |
| `pau diff [--baseline FILE] [--data-dir DIR] [--json]` | Compare current sockets and firewall state against a saved baseline. |

### Complete Options Table

| Subcommand | Flag | Default | Description |
| :--- | :--- | :--- | :--- |
| `scan` | `--tcp` | both | Show TCP sockets only |
| `scan` | `--udp` | both | Show UDP sockets only |
| `scan` | `--no-loopback` | off | Hide loopback-only listeners |
| `scan` | `--no-multicast` | off | Hide multicast listeners |
| `exposed` | `--tcp` | both | Show TCP sockets only |
| `exposed` | `--udp` | both | Show UDP sockets only |
| `snapshot` | `--label NAME` | none | Optional label stored in baseline metadata |
| `snapshot` | `--data-dir DIR` | `~/.local/share/portaudit` | Override baseline storage directory |
| `diff` | `--baseline FILE` | latest | Path to a specific baseline JSON file |
| `diff` | `--data-dir DIR` | `~/.local/share/portaudit` | Override baseline storage directory |
| All | `--json` | off | Emit structured JSON output |
| Global | `-V`, `--version` | — | Print PortAudit version and exit |

### Effective Exposure Labels

| Label | Meaning |
| :--- | :--- |
| `EXPOSED` | Listening on a non-loopback address and allowed from Anywhere (or no active firewall) |
| `RESTRICTED` | Listening on network, but firewall rule restricts source to a specific IP/CIDR |
| `BLOCKED` | Listening on network, but explicitly denied or blocked by default incoming firewall policy |
| `LOCAL` | Bound strictly to loopback (`127.0.0.0/8`, `::1`, or `%lo`) |
| `MULTICAST` | Multicast discovery listener (e.g. mDNS `224.0.0.251:5353`, WS-Discovery) |
| `UNKNOWN` | Listening on network, but firewall rules could not be read without `sudo` |

## 4. Practical Troubleshooting and Security Workflows

### Workflow A: Checking Real Exposure on a Server or Laptop

Run with `sudo` so `pau` can read firewall rules (`ufw`/`nft`) and root-owned PIDs:

```bash
sudo pau
```

Focus solely on ports that are reachable or unverified:

```bash
sudo pau exposed
```

### Workflow B: Inspecting Parsed Firewall Rules

```bash
sudo pau firewall
```

### Workflow C: Detecting Unexpected New Ports After Updates or Deploys

1. Capture a known-good baseline:

```bash
sudo pau snapshot --label hardened-baseline
```

2. Later, check for new listeners, escalated exposure (such as a service switching from `127.0.0.1` to `0.0.0.0`), process changes, or firewall policy changes:

```bash
sudo pau diff
```

## 5. Diagnosis Codes Reference

| Code | Severity | Meaning | Typical Action |
| :--- | :--- | :--- | :--- |
| `HIGH_RISK_PORT_EXPOSED` | critical | Sensitive port (FTP, Telnet, SMB, Redis, MySQL, PostgreSQL, Docker 2375, MongoDB, etc.) is exposed | Bind to `127.0.0.1` or block/restrict in firewall |
| `HIGH_RISK_PORT_UNVERIFIED` | warn | Sensitive port listening on network; firewall unreadable without `sudo` | Re-run `sudo pau exposed` |
| `FIREWALL_INACTIVE` | warn | No active firewall detected with non-loopback listeners | Enable `ufw`, `firewalld`, or `nftables` |
| `FIREWALL_UNCHECKED_PERMS` | info | Firewall rules require root privileges | Run `sudo pau` |
| `EXPOSED_NETWORK_PORTS` | info | Non-high-risk ports allowed by firewall/policy | Confirm intentional and save baseline |
| `BASELINE_NEW_EXPOSED_PORT` | critical/warn | New exposed or unverified port appeared since baseline | Investigate listener before updating baseline |
| `BASELINE_EXPOSURE_ESCALATED` | critical | Existing port became more exposed since baseline | Audit bind address and firewall rules |
| `BASELINE_FIREWALL_DRIFT` | warn | Firewall backend, status, or default incoming policy changed | Inspect `sudo pau firewall` |
| `BASELINE_DRIFT_DETECTED` | info | Non-critical socket changes detected | Update baseline with `pau snapshot` if expected |
| `BASELINE_MATCH` / `HEALTHY` | ok | No drift or high-risk exposure detected | No action required |

## 6. Storage Locations, Exit Codes, and Environment

| Item | Meaning |
| :--- | :--- |
| `~/.local/share/portaudit/baselines/baseline_*.json` | Saved JSON socket and firewall baselines |
| Exit code `0` | Healthy / no critical exposure or escalated drift |
| Exit code `1` | Critical exposure, escalated drift, or socket query error |
| Exit code `2` | Invalid argument or missing baseline |
| `NO_COLOR` | Disables ANSI terminal colors when set to any non-empty value |

## 7. Quick Verification and Manual Page

```bash
man pau
pau --version
python3 -m unittest discover -s tests -v
```
