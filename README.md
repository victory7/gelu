<div align="center">

# 🛡️ gelu

**A Linux firewall you can actually see.**

Live traffic, ordered rules with exceptions, and NAT, in one terminal UI.<br>
Talks straight to the kernel. No `nft` command needed.

![Rust](https://img.shields.io/badge/Rust-2024-orange?logo=rust)
![Linux](https://img.shields.io/badge/Linux-5.2%2B-blue?logo=linux&logoColor=white)
![Static binary](https://img.shields.io/badge/binary-single%20static%20file-success)

<img src="docs/images/traffic.png" alt="gelu traffic tab: internet throughput per Docker network and traffic between interfaces" width="100%">

</div>

- 🚨 **Built for bad days:** the Live screen shows who is flooding you, and one key puts them in the cage.
- 👀 **See everything:** interfaces, throughput, ports, connections and hosts, with Docker networks shown by name.
- 🎯 **Rules that read like you think:** first match wins, and any rule can have exceptions, which can have their own.
- ⏪ **Hard to lock yourself out:** every apply rolls back after 30 seconds unless you confirm it.
- 🤝 **Leaves other tools alone:** Docker, libvirt and ufw rules stay in place, and gelu shows them next to its own.
- ⚡ **Direct to the kernel:** rules load over netlink in one all-or-nothing transaction.

## Quick start

```sh
# portable static binary: no glibc dependency, copy this one file anywhere (x86_64)
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl

sudo target/x86_64-unknown-linux-musl/release/gelu tui
```

It opens on the Live screen, which works right away. For the counters on the other tabs, press `a` to apply
and `y` to keep the ruleset. The default config accepts everything.

**Needs:** a kernel with nf_tables, 5.2 or newer (for NAT in `inet` tables), `ip` (iproute2), and root for
counters and applying.

<details>
<summary>Building against glibc instead</summary>

`cargo build --release` produces `target/release/gelu`, which only runs on machines whose glibc is at
least as new as the build host's.

</details>

## The tabs

Switch with `0`–`7`, `Tab` or `→`.

### 0 · Live

What's getting in right now, who is sending it and which ports they're hitting. Here, 152 addresses in one
network are flooding port 443. gelu folds crowded internet networks into one row, so the attack is at the top:

![Live tab during a SYN flood](docs/images/live-flood.png)

Pick the row and press `c`. The flood moves to the red graph, and everyone else carries on:

![Live tab after caging the attacker](docs/images/live-caged.png)

**Load** is the sender's biggest share of all traffic, packets or connection attempts. Red means a big share
that also opens 200 or more connections per second.

#### The cage

The cage blocks an address for a while, and lets it out by itself.

- **Instant:** no apply and no confirmation. `u` undoes it.
- **Thorough:** it works in both directions and cuts connections that are already open.
- **Cheap:** packets are dropped before connection tracking, so a caged flood can't fill that table.
- **Safe:** it refuses to cage this machine, the default gateway, or anyone logged in over SSH.
- **Separate:** applies and rollbacks don't touch it. A reboot or `gelu disable` empties it.

`c` cages for 10 minutes; press it again for 1 hour, 1 day, then 7 days. `C` cages the whole /24 (or /64 for
IPv6), which can include innocent neighbours. From the shell:

```sh
sudo gelu cage add 203.0.113.9 --for 1h
sudo gelu cage add 198.51.100.0/24
sudo gelu cage list
sudo gelu cage free 203.0.113.9    # or `all`
```

> [!NOTE]
> The cage can't help when a flood fills your internet link before it reaches this machine, or when it comes
> from countless forged addresses. gelu warns you about the second case. For both, contact your provider or
> use DDoS protection upstream.

### 1 · Interfaces

Every interface with addresses, live rates, totals and drops. `v` shows or hides container veths.

![Interfaces tab](docs/images/interfaces.png)

- **Hardware:** the kernel shows a real device (PCI/USB NIC, Wi-Fi).
- **Docker:** `docker0`, `br-<id>` bridges labelled with their Docker network name (when `docker` is reachable), and their veths.
- **Software:** everything else, such as loopback, libvirt `virbr*`, VPNs and tunnels.

### 2 · Traffic

Internet throughput split by this host, Docker network and LAN, then traffic for each pair of interfaces.
That's the screenshot at the top.

### 3 · Ports

Packets in, out and forwarded per port. Replies count toward the connection's *service* port, so a reply
from a remote `:443` shows up under 443 and not under a random high port.

![Ports tab](docs/images/ports.png)

### 4 · Rules

Ordered rules with live hit counters. Exceptions are nested under the rule they belong to.

![Rules tab](docs/images/rules.png)

Press `E` to add an exception to the selected rule. Anything you leave empty is inherited from it:

![Adding an exception](docs/images/exception.png)

### 5 · NAT

Masquerade, SNAT and DNAT with hit counters. Disabled entries are struck through.

![NAT tab](docs/images/nat.png)

### 6 · Connections

Who talks to whom, on which service, and how much each way. `/` filters by IP, port or network name.
Press `n` on a row to open a new rule already filled in to block it.

![Connections tab](docs/images/connections.png)

`h` switches to totals per IP:

![Hosts view](docs/images/hosts.png)

Covers TCP and UDP over IPv4 and IPv6. Counting starts at the first apply; idle entries expire after 30 minutes.

### 7 · Existing

A read-only view of what other tools have set up: ufw, iptables (nft and legacy, IPv4 and IPv6) and every
nftables base chain in the order the kernel runs them, with notes about conflicts. `r` reads it again.

![Existing tab](docs/images/existing.png)

## Applying safely

Press `a` and the new ruleset goes live with a countdown. `y` keeps it, `n` rolls back, and doing nothing
rolls back too.

![Apply confirmation with countdown](docs/images/confirm.png)

From the shell it works the same way:

```sh
gelu show            # print the ruleset in nft syntax, change nothing
sudo gelu apply      # load it; type `yes` within 30 s to keep it
sudo gelu disable    # remove gelu's filter and NAT rules, and empty the cage
sudo gelu uninstall  # remove the counters as well
```

> [!IMPORTANT]
> A packet must pass **every** firewall table in the kernel. A gelu `accept` can't override a `drop` from
> another tool, such as Docker's FORWARD policy. Tab 7 points these out.

## Rules and exceptions

```sh
gelu rule add drop --iif 'br-*' --oif eth0             # #1: containers can't reach the internet
gelu rule except 1 accept --proto tcp --dport 80,443   # #2: ...except web
gelu rule except 2 drop --src 172.18.0.9               # #3: ...but not for this container
gelu rule move 1 1
gelu rule disable 2
gelu rule del 3
gelu policy input drop
```

An exception runs before its parent and inherits every field it doesn't set.

| Values can be | Example |
|---|---|
| lists | `80,443` |
| negated | `!10.0.0.0/8` |
| CIDRs | `192.168.1.0/24` |
| port ranges | `8000-9000` |
| interface wildcards | `br-*` |

## NAT

```sh
gelu nat masq --oif eth0 --src 10.10.0.0/24
gelu nat snat --oif eth0 --src 10.0.0.0/24 --to 203.0.113.7
gelu nat dnat --iif eth0 --dport 8080 --to 10.10.0.5:80
gelu forwarding on
```

These commands edit the config. Run `sudo gelu apply` to load it.

## Everything from the shell

| Command | Shows |
|---|---|
| `gelu status` | overview, including other firewalls |
| `gelu ifaces [--all]` | interfaces (`--all` includes veths) |
| `gelu traffic` | internet and per-interface traffic |
| `gelu gateway`, `gelu routes` | default gateway, routes |
| `gelu cage list` | who is caged, for how long, and what was dropped |
| `gelu ports` | packets per port |
| `gelu conns [-f text]` | connections |
| `gelu hosts` | totals per IP |
| `gelu rule list`, `gelu nat list` | rules and NAT with hit counters |
| `gelu existing` | rules from other tools |

## Keys

| Where | Keys |
|---|---|
| Everywhere | `0`–`7` / `Tab` switch · `j` `k` move · `n` new rule · `r` refresh · `s` save · `a` apply · `q` quit |
| Live | `↑` `↓` pick · `c` cage, again for longer · `C` cage its network · `x` let out · `u` undo · `v` show every address |
| Rules | `E` exception · `Enter` edit · `J` `K` reorder · `t` action/policy · `e` enable · `x` delete |
| NAT | `n` new · `Enter` edit · `J` `K` reorder · `e` enable · `x` delete |
| Connections | `h` hosts · `/` filter · `n` rule from the selected row |
| Forms | `Tab` `↑` `↓` field · `←` `→` `Space` change · `Ctrl-U` clear · `Enter` save · `Esc` cancel |

On **In iface** and **Out iface**, `Space` opens a searchable list of the machine's interfaces. You can also
type a name, wildcard or `!x` directly.

## How it works

gelu programs the kernel's nf_tables engine over netlink and only owns these tables:

- **`inet gelu`** holds the filter and NAT rules, and is replaced as a whole on every apply.
- **`inet gelu_stats_v2`** holds the counters. It never drops anything, and survives applies.
- **`inet gelu_cage`** holds the cage. It exists once something has been caged.
- **`inet gelu_live`** counts for the Live screen. It's loaded while the TUI is open and removed when you quit.

It never flushes anyone else's rules. Config lives in `/etc/gelu/gelu.json`; change that with `--config` or
`GELU_CONFIG`.

---

<sub>Screenshots are from a demo network with example addresses.</sub>
