# infoblox-audit usage guide

**English** | [Español](GUIA.md)

This guide explains every mode and option with examples. The outputs are real: they were
captured against a simulated WAPI with test data (Grid "Peski-Grid"). Trimmed parts are
marked with `…`.

1. [Install and connect](#1-install-and-connect)
2. [Interactive mode](#2-interactive-mode)
3. [Common options](#3-common-options)
4. [search: search, hostfile and --type](#4-search)
5. [info](#5-info)
6. [structure](#6-structure)
7. [ipam](#7-ipam)
8. [dhcp](#8-dhcp)
9. [dns](#9-dns)
10. [audit](#10-audit)
11. [report](#11-report)
12. [How options combine](#12-how-options-combine)
13. [Quick recipes and common problems](#13-quick-recipes-and-common-problems)

---

## 1. Install and connect

```bash
pip install infoblox-audit          # installs the infoblox-audit command
# or from source: pip install -r requirements.txt && python infoblox_audit.py ...
```

There are three ways to tell it which Grid and user to use:

```bash
# a) Options (a missing user or password is prompted for)
infoblox-audit info --url gm.peski.mx -u auditor_ro

# b) Environment variables
export INFOBLOX_URL=gm.peski.mx
export INFOBLOX_USER=auditor_ro
infoblox-audit info                 # prompts for the password without echoing it

# c) ~/.infoblox.ini (copy infoblox.ini.example and chmod 600 it)
```

`--url gm.peski.mx` gets `https://` added. A full URL (`https://gm.peski.mx`) also works.

About `-p/--password`:

- `-p` alone, with no value, forces the prompt even if `INFOBLOX_PASSWORD` is set.
- `-p MyPassword` works, but the password stays in your shell history and is visible in
  the process list. Prefer the prompt or the environment variable.

The tool only sends `GET` requests: it never changes anything on the Grid.

---

## 2. Interactive mode

Run the tool **without a command** to start the interactive mode:

1. It asks for anything missing: URL, user and password.
2. It connects once.
3. It asks for the mode and that mode's options.
4. It prints the result and asks for the mode again. Exit with `quit` or Ctrl+C.

```
$ infoblox-audit --url gm.peski.mx
infoblox-audit 1.0.2 · interactive mode (type 'quit' or press Ctrl+C to exit)
Username: auditor_ro
Password:
Connected to https://gm.peski.mx · WAPI v2.12.3

Mode [search, structure, ipam, dhcp, dns, audit, report, info, quit] [search]: search
Query: FQDN, IP, MAC or text (several separated by spaces), or @file for a hostfile: aabb.ccdd.ee01 10.20.30.40
Type filter (all, dns, ipam, dhcp) [all]: dhcp
Also use WAPI Global Search? (y/N) [n]:
infoblox-audit · search · https://gm.peski.mx · WAPI v2.12.3

Results for 2 entries (4)
+--------+----------------+------------+--------------------+--------------------+-------------------+---------------------------------+---------+
| Type   | Query          | Name       | Object             | Matched property   | Matched Value     | IP Address / Date               | View    |
|--------+----------------+------------+--------------------+--------------------+-------------------+---------------------------------+---------|
| DHCP   | aabb.ccdd.ee01 | impresora  | Fixed Address      | MAC Address        | aa:bb:cc:dd:ee:01 | 10.20.30.5                      | default |
| DHCP   | aabb.ccdd.ee01 | srv        | Fixed Address      | MAC Address        | aa:bb:cc:dd:ee:01 | 10.50.0.5                       | default |
| DHCP   | aabb.ccdd.ee01 | peskicorp  | DHCP Lease         | MAC Address        | aa:bb:cc:dd:ee:01 | 10.20.30.120 (2025-12-06 05:46) | default |
| DHCP   | aabb.ccdd.ee01 | permitidos | MAC Filter Address | MAC Address        | aa:bb:cc:dd:ee:01 |                                 |         |
+--------+----------------+------------+--------------------+--------------------+-------------------+---------------------------------+---------+
…
Mode [search, structure, ipam, dhcp, dns, audit, report, info, quit] [search]: quit
```

What each mode asks (Enter accepts the value in brackets):

| Mode | Questions |
|---|---|
| search | Entries separated by spaces, or `@file` for a hostfile; type filter; whether to use Global Search |
| structure | Container depth |
| ipam | Minimum utilization; filter regex |
| dhcp | Minimum range utilization; list fixed addresses?; include lease summary? |
| dns | Zone regex; zone whose records to list |
| audit | Areas (grid, dns, ipam, dhcp); minimum severity |
| report | Output folder |
| info | Nothing |

Common options given at start-up (`--view`, `--network-view`, `--format`, `--width`,
`--table-style`…) apply to every mode of the session. For example,
`infoblox-audit --url gm.peski.mx --view default --table-style github`.

---

## 3. Common options

They work with every command and can go before or after it:
`infoblox-audit --url X search …` and `infoblox-audit search … --url X` do the same.

| Option | What it does | When to use it |
|---|---|---|
| `--url URL` | Grid Master | Always, unless it is in `INFOBLOX_URL` or the INI |
| `-u, --user` | WAPI user | When it is not in `INFOBLOX_USER` |
| `-p, --password [PASSWORD]` | Password; without a value it is prompted for | See the security note in section 1 |
| `--wapi-version V` | Pins the WAPI version (default `auto`) | Rarely: `auto` picks the Grid's highest |
| `--config FILE` | Alternate INI (default `~/.infoblox.ini`) | One INI per Grid |
| `-k, --insecure` | Skips TLS certificate checks | Lab only; in production use `INFOBLOX_CA_BUNDLE` |
| `--timeout S` | Seconds per request (default 60) | Large Grids or slow links |
| `--view VIEW` | Limits DNS to one view | Internal/external views |
| `--network-view NV` | Limits IPAM/DHCP to one network view | Several network views |
| `--format table\|json\|csv` | Output format | `json` for scripts, `csv` for Excel |
| `-o, --output` | JSON file or CSV folder (`-` = screen) | Together with `--format` |
| `--limit N` | Max objects **per object type** (default 100000) | Quick tests |
| `--width N` | Max column width (default 50; 0 = no limit) | Wide tables, or to see full text |
| `--table-style STYLE` | tabulate style | `psql` (default), `grid`, `github` (to paste into Markdown), `simple`, `fancy_grid`, `plain` |
| `--no-progress` | Hides the progress bar | In scripts or when recording the terminal (the bar is only drawn on a terminal, on stderr) |
| `-v, --verbose` | WAPI details and failed queries | When something comes back empty or odd |

Example of `--table-style github`:

```
$ infoblox-audit search 10.20.30.40 --table-style github
| Type   | Name                     | Object       | Matched property   | Matched Value   | IP Address / Date   | Comment         | View    |
|--------|--------------------------|--------------|--------------------|-----------------|---------------------|-----------------|---------|
| DNS    | peskicorp.peski.mx       | A Record     | IPv4 Address       | 10.20.30.40     | 10.20.30.40         |                 | default |
…
```

---

## 4. search

Finds everything related to one or more entries. The kind of each entry is detected
automatically:

| Entry | Detected as | What it queries |
|---|---|---|
| `peskicorp.peski.mx` | `fqdn` | A, AAAA, Host, CNAME, PTR, MX, TXT and SRV records, the zone and leases by hostname; then every IP found |
| `10.20.30.40` or an IPv6 address | `ip` | IPAM status, A/AAAA, Host, PTR, fixed address, lease and the containing network |
| `aa:bb:cc:dd:ee:01`, `AA-BB-…`, `aabb.ccdd.ee01`, `aabbccddee01` | `mac` | Fixed addresses, leases, IPAM, Host records and MAC filters; then every IP found |
| `00:50:56` | `mac_prefix` | Fixed addresses, leases and MAC filters whose MAC starts like that (e.g. a vendor OUI) |
| `peskicorp` (no dot) | `text` | WAPI Global Search |

| Option | What it does |
|---|---|
| `ENTRY …` | One or more entries separated by spaces |
| `-hf, --hostfile FILE` | Reads the entries from a file (`-` = stdin). Can be combined with entries on the command line |
| `-t, --type dns,ipam,dhcp` | Only those sections. Also skips the other sections' queries, so it is faster |
| `--global` | Adds the WAPI Global Search, which looks at every object |
| `--no-fallback` | Do not fall back to Global Search when the specific lookups of an entry find nothing |
| `--regex` | Treats entries as regular expressions (with text or `--global`) |
| `--no-follow` | For a MAC, does not follow the IPs found |
| `--details` | After the table, prints every field of each object |
| `--layout gui\|classic` | `gui` (default): Grid Manager Global Search columns. `classic`: Type, Object type, Name, Value, View |

### Columns

| Column | Meaning |
|---|---|
| **Type** | Section where the row was found: `DNS`, `IPAM` or `DHCP` |
| **Query** | Entry that found the row (shown only with several entries) |
| Name | Object name |
| Object | Object type as the GUI names it: A Record, Fixed Address, DHCP Lease… |
| Matched property / Matched Value | Field of the object that matched and its value. `Contains the IP` = the network containing the IP; `Related` = found by following an IP |
| IP Address / Date | The object's IP and, if it has one, a date (e.g. lease end) in your local time |
| Comment, View | Comment and DNS view or network view |

### Hostfile

File rules:

- One entry per line.
- `#` starts a comment and blank lines are ignored.
- A line with several words adds each word as an entry, so the `/etc/hosts` format works as is.
- `localhost` and loopback or multicast addresses are skipped.
- Repeated entries are searched only once.

```
$ cat hosts.txt
# servers
peskicorp.peski.mx
10.20.30.40   # ip
aa:bb:cc:dd:ee:01
127.0.0.1 localhost
```

```
$ infoblox-audit search -hf hosts.txt
Results for 3 entries (16)
+--------+--------------------+--------------------------+--------------------+--------------------+--------------------+---------------------------------+-----------------+---------+
| Type   | Query              | Name                     | Object             | Matched property   | Matched Value      | IP Address / Date               | Comment         | View    |
|--------+--------------------+--------------------------+--------------------+--------------------+--------------------+---------------------------------+-----------------+---------|
| DNS    | peskicorp.peski.mx | peskicorp.peski.mx       | A Record           | Name               | peskicorp.peski.mx | 10.20.30.40                     |                 | default |
| DNS    | peskicorp.peski.mx | 40.30.20.10.in-addr.arpa | PTR Record         | Domain Name        | peskicorp.peski.mx | 10.20.30.40                     |                 | default |
| IPAM   | peskicorp.peski.mx | peskicorp.peski.mx       | IPv4 Address       | Names              | peskicorp.peski.mx | 10.20.30.40                     |                 | default |
| IPAM   | peskicorp.peski.mx | 10.20.30.0/24            | IPv4 Network       | Contains the IP    | 10.20.30.0/24      |                                 | Usuarios piso 3 | default |
| DHCP   | peskicorp.peski.mx | peskicorp                | DHCP Lease         | Client Hostname    | peskicorp          | 10.20.30.120 (2025-12-06 05:46) |                 | default |
| DNS    | 10.20.30.40        | peskicorp.peski.mx       | A Record           | IPv4 Address       | 10.20.30.40        | 10.20.30.40                     |                 | default |
…
| DHCP   | aa:bb:cc:dd:ee:01  | permitidos               | MAC Filter Address | MAC Address        | aa:bb:cc:dd:ee:01  |                                 |                 |         |
+--------+--------------------+--------------------------+--------------------+--------------------+--------------------+---------------------------------+-----------------+---------+

Entries searched (3)
+--------------------+---------------+-----------+
| Query              | Detected as   | Results   |
|--------------------+---------------+-----------|
| peskicorp.peski.mx | fqdn          | 5         |
| 10.20.30.40        | ip            | 4         |
| aa:bb:cc:dd:ee:01  | mac           | 7         |
+--------------------+---------------+-----------+

Summary: entries=3  total=16  DNS=5  IPAM=6  DHCP=5
Completed in 4.37 s (41 WAPI queries)
```

The "Entries searched" table shows at a glance which entries found nothing
(`Results` = 0).

When the specific lookups of an entry find nothing, the tool automatically tries the WAPI
Global Search (partial match on every object type, like the Grid Manager search bar). The
summary then shows `global_fallback=N`. Use `--no-fallback` to turn it off.

While it searches, a green progress bar (drawn with `rich`) is shown on stderr (only on a terminal, so JSON, CSV and
pipes stay clean):

```
Progress : ━━━━━━━━━━━━━━━━━━━━╺━━━━━━━━━━━━━━━━━━━  50% 0:00:02 2/4 · 19 queries · web01.peski.mx
```

At the end the tool prints how long it took and how many WAPI queries it made
(`Completed in 4.37 s (41 WAPI queries)`). With `--format json` that line goes to stderr and
the JSON carries `meta.elapsed_seconds` and `meta.wapi_queries`. `--no-progress` hides the bar.

### `--type`

The same hostfile, DNS and DHCP only:

```
$ infoblox-audit search -hf hosts.txt --type dns,dhcp
Results for 3 entries (10)
| Type   | Query              | Name                     | Object             | Matched property   | …
| DNS    | peskicorp.peski.mx | peskicorp.peski.mx       | A Record           | Name               |
| DNS    | peskicorp.peski.mx | 40.30.20.10.in-addr.arpa | PTR Record         | Domain Name        |
| DHCP   | peskicorp.peski.mx | peskicorp                | DHCP Lease         | Client Hostname    |
| DNS    | 10.20.30.40        | peskicorp.peski.mx       | A Record           | IPv4 Address       |
…
```

With `--type dhcp`, a MAC only shows its fixed addresses, leases and MAC filters. With
`--type dns`, only its Host records.

### A MAC in Cisco format, and an OUI

```
$ infoblox-audit search 0050.569a.0102
+--------+--------------+---------------+--------------------+-------------------+---------------------+------------+---------+
| Type   | Name         | Object        | Matched property   | Matched Value     | IP Address / Date   | Comment    | View    |
|--------+--------------+---------------+--------------------+-------------------+---------------------+------------+---------|
| IPAM   | 10.50.0.0/24 | IPv4 Network  | Contains the IP    | 10.50.0.0/24      |                     | Servidores | default |
| DHCP   | vm-app01     | Fixed Address | MAC Address        | 00:50:56:9a:01:02 | 10.50.0.20          | VM VMware  | default |
+--------+--------------+---------------+--------------------+-------------------+---------------------+------------+---------+
Summary: entries=1  total=2  query_type=mac  normalized_mac=00:50:56:9a:01:02  IPAM=1  DHCP=1

$ infoblox-audit search 00:50:56          # every VMware VM with a reservation or lease
| DHCP   | vm-app01 | Fixed Address | MAC Address | 00:50:56:9a:01:02 | 10.50.0.20 | VM VMware | default |
```

### `--layout classic`

```
$ infoblox-audit search 10.20.30.40 --layout classic
+--------+---------------+--------------------------+-----------------------------------+---------+
| Type   | Object type   | Name                     | Value                             | View    |
|--------+---------------+--------------------------+-----------------------------------+---------|
| DNS    | record:a      | peskicorp.peski.mx       | 10.20.30.40                       | default |
| DNS    | record:ptr    | 40.30.20.10.in-addr.arpa | 10.20.30.40 -> peskicorp.peski.mx | default |
| IPAM   | ipv4address   | peskicorp.peski.mx       | 10.20.30.40 USED [A,PTR]          | default |
| IPAM   | network       | 10.20.30.0/24            | Usuarios piso 3                   | default |
+--------+---------------+--------------------------+-----------------------------------+---------+
```

More examples:

```bash
infoblox-audit search peskicorp                           # text: Global Search
infoblox-audit search 'peski.*corp' --global --regex
infoblox-audit search 10.20.30.40 --details               # every field
cat list.txt | infoblox-audit search -hf -                # from stdin
infoblox-audit search -hf /etc/hosts --type dns           # what in my /etc/hosts exists in DNS?
```

---

## 5. info

Shows the WAPI version, the Grid and its members. Run it first: it confirms the
connection and the permissions. It has no options of its own.

```
$ infoblox-audit info
Grid members (3)
+----------------+-----------+-------------+------------+------------+------+-------------+-------+--------+----------+-------------+
| Host Name      | IPv4      | Role        | Platform   | Hardware   | HA   | NIOS        | DNS   | DHCP   | Status   | Alerts      |
|----------------+-----------+-------------+------------+------------+------+-------------+-------+--------+----------+-------------|
| gm.peski.mx    | 10.0.0.11 | Grid Master | PHYSICAL   | IB-1425    | no   | 9.0.3-50212 | off   | ?      | WORKING  |             |
| dns1.peski.mx  | 10.0.0.13 | member      | PHYSICAL   | IB-1425    | no   |             | on    | off    | WORKING  |             |
| dhcp1.peski.mx | 10.0.0.14 | member      | PHYSICAL   | IB-1425    | no   |             | off   | on     | WARNING  | DHCP=FAILED |
+----------------+-----------+-------------+------------+------------+------+-------------+-------+--------+----------+-------------+
Summary: grid=Peski-Grid  wapi_version=2.12.3  wapi_supported_versions=["1.0", "2.5", "2.10", "2.12", "2.12.3"]
```

How to read it:

- `?` means your user could not read that property.
- An empty NIOS column means your user cannot read `upgradestatus`.
- `Alerts` lists services in `FAILED`, `WARNING` or `OFFLINE`.

---

## 6. structure

Grid tree with three branches:

- **Members**
- **IPAM/DHCP**: network view, container `[C]`, network `[N]` and range `[R]`, with utilization
- **DNS**: view, zone type and zone

| Option | What it does |
|---|---|
| `--depth N` | Container levels to show (0 = all) |
| `--no-ranges` | Hides DHCP ranges |
| `--max-zones N` | Zones per type and view (default 50; 0 = all) |
| `--tables` | Also prints the tables |

```
$ infoblox-audit structure --depth 1 --no-ranges
Grid: Peski-Grid   (WAPI v2.12.3)
├── Members (3)
│   ├── gm.peski.mx 10.0.0.11 (Grid Master, PHYSICAL) services: -  status: WORKING
│   ├── dns1.peski.mx 10.0.0.13 (member, PHYSICAL) services: dns  status: WORKING
│   └── dhcp1.peski.mx 10.0.0.14 (member, PHYSICAL) services: dhcp  status: WARNING  ⚠ DHCP=FAILED
├── IPAM / DHCP: 2 network view(s), 2 containers, 5 networks, 2 ranges
│   ├── Network view: default (default)  DNS views: default, interna
│   │   ├── [C] 10.0.0.0/8 [12.0%]  # Corporativo
│   │   │   └── … 2 more object(s)
│   │   └── [N] 2001:db8::/64  # v6
│   └── Network view: lab
│       └── [N] 192.168.1.0/24 [40.0%] (disabled)  # lab
└── DNS: 3 view(s), 5 zones
    ├── DNS view: default (default)  network view: default  zones: 4
    │   ├── authoritative (2)
    │   │   ├── 30.20.10.in-addr.arpa  NS group: nsg-int
    │   │   └── peski.mx  P:dns1.peski.mx
    │   ├── delegated (1)
    │   │   └── sub.peski.mx  → ns.sub.peski.mx (1.2.3.4)
    │   └── forward (1)
    │       └── partner.com  → dns.google (8.8.8.8)
    …
```

Without `--depth` you get the full tree, with ranges and their server
(`[R] 10.20.30.100 - 10.20.30.200 [97.0%]  FAILOVER: fo-cdmx`).

---

## 7. ipam

| Option | What it does |
|---|---|
| `--min-util N` | Only objects with utilization ≥ N % |
| `--filter REGEX` | Regex over any column: network, comment, EA, member |
| `--no-containers` | Networks only |

```
$ infoblox-audit ipam --min-util 80 --no-containers
Containers and networks (2)
+---------+---------------+----------------+----------+---------------+----------------+------------+-----------------+-----------+
| Kind    | Network       | Network View   | Util %   | DHCP Util %   | DHCP Members   | Disabled   | Comment         | EA        |
|---------+---------------+----------------+----------+---------------+----------------+------------+-----------------+-----------|
| network | 10.20.30.0/24 | default        | 93.5     |               | dhcp1.peski.mx |            | Usuarios piso 3 | Site=CDMX |
| network | 10.50.0.0/24  | default        | 82.0     |               | dhcp1.peski.mx |            | Servidores      |           |
+---------+---------------+----------------+----------+---------------+----------------+------------+-----------------+-----------+
```

```bash
infoblox-audit ipam --filter CDMX                    # comment or EA containing CDMX
infoblox-audit ipam --filter '^10\.20\.'             # 10.20.x networks
infoblox-audit ipam --filter 'Site=(CDMX|MTY)'
```

---

## 8. dhcp

| Option | What it does |
|---|---|
| `--min-util N` | Only ranges with utilization ≥ N % |
| `--fixed` | Lists every fixed address |
| `--leases` | Lease summary per network and state |
| `--lease-limit N` | Max leases to read (default 50000) |

```
$ infoblox-audit dhcp --min-util 90
Members and DHCP service (3)
| Host Name      | IPv4      | DHCP   | Status   | Alerts      |
| dhcp1.peski.mx | 10.0.0.14 | on     | WARNING  | DHCP=FAILED |
…
DHCP ranges (1)
+-----------------------------+---------------+----------------+--------+-------------------+----------+------------+-----------+
| Range                       | Network       | Network View   | Name   | Server            | Util %   | Disabled   | Comment   |
|-----------------------------+---------------+----------------+--------+-------------------+----------+------------+-----------|
| 10.20.30.100 - 10.20.30.200 | 10.20.30.0/24 | default        |        | FAILOVER: fo-cdmx | 97.0     |            |           |
+-----------------------------+---------------+----------------+--------+-------------------+----------+------------+-----------+

Failover associations (1)
| fo-cdmx | dhcp1.peski.mx | dhcp2.peski.mx | 128 | | |
…
Fixed addresses per network (2)
| default        | 10.20.30.0/24 | 1 |
| default        | 10.50.0.0/24  | 2 |
```

`Server = NONE` means nobody serves the range; `audit` flags it as WARN.

---

## 9. dns

| Option | What it does |
|---|---|
| `--filter REGEX` | Only zones whose name matches |
| `--zone ZONE` | Lists the zone's records |
| `--count-records` | Counts records per authoritative zone (slow with many zones) |

```
$ infoblox-audit dns --filter peski
DNS zones (2)
+---------------+--------------+---------+----------+-----------------------------+------------+------------+-----------+
| Zone Type     | FQDN         | View    | Format   | Servers                     | NS Group   | Disabled   | Comment   |
|---------------+--------------+---------+----------+-----------------------------+------------+------------+-----------|
| authoritative | peski.mx     | default | FORWARD  | P:dns1.peski.mx             |            |            |           |
| delegated     | sub.peski.mx | default |          | → ns.sub.peski.mx (1.2.3.4) |            |            |           |
+---------------+--------------+---------+----------+-----------------------------+------------+------------+-----------+
```

```bash
infoblox-audit dns --zone peski.mx --view default    # records of the zone in that view
infoblox-audit dns --view interna --filter 'in-addr\.arpa$' --count-records
```

---

## 10. audit

Findings with severity CRIT, WARN or INFO. The first column, `Type`, is the area: GRID,
IPAM, DHCP or DNS.

| Option | What it does |
|---|---|
| `-t, --type grid,dns,ipam,dhcp` | Only the checks of those areas |
| `--min-severity CRIT\|WARN\|INFO` | Only that severity or higher |
| `--warn N` / `--crit N` | Utilization thresholds (default 80 / 90) |
| `--deep`, `--deep-max N` | Looks for IP conflicts network by network (slow) |

```
$ infoblox-audit audit --min-severity WARN
Findings (7)
+--------+------------+----------------------------------+-----------------------------+---------+-----------------------+
| Type   | Severity   | Check                            | Object                      | View    | Detail                |
|--------+------------+----------------------------------+-----------------------------+---------+-----------------------|
| DHCP   | CRIT       | DHCP range almost exhausted      | 10.20.30.100 - 10.20.30.200 | default | utilization 97.0%     |
| GRID   | CRIT       | Service problem                  | dhcp1.peski.mx              |         | DHCP=FAILED           |
| IPAM   | CRIT       | Network almost full              | 10.20.30.0/24               | default | utilization 93.5%     |
| DHCP   | WARN       | Duplicate MAC in fixed addresses | aa:bb:cc:dd:ee:01           | default | 10.20.30.5, 10.50.0.5 |
| DHCP   | WARN       | Range without DHCP server        | 10.20.31.10 - 10.20.31.50   | default | no member serves it   |
| GRID   | WARN       | Member with warnings             | dhcp1.peski.mx              |         | NODE_STATUS=WARNING   |
| IPAM   | WARN       | High network utilization         | 10.50.0.0/24                | default | utilization 82.0%     |
+--------+------------+----------------------------------+-----------------------------+---------+-----------------------+
…
Summary: CRIT=3  WARN=4  INFO=0

$ infoblox-audit audit --type dns
| DNS    | INFO       | DNS view without zones   | vacia       |         |                             |
| DNS    | INFO       | Disabled zone            | huerfana.mx | interna | authoritative               |
| DNS    | INFO       | Zone without secondaries | peski.mx    | default | single authoritative server |
```

The README lists every check.

---

## 11. report

Runs everything and saves it to a folder. It accepts the `audit` options (`--type`,
`--warn`, `--crit`, `--deep`), plus `--leases` and `--out FOLDER`.

```
$ infoblox-audit report --out ./report
Report written to ./report/ (report.html, infoblox_audit.json, structure.txt, *.csv)
```

The folder contains:

- `report.html`: summary cards, findings, the tree and tables you can filter and sort.
- `infoblox_audit.json`: everything as JSON.
- `structure.txt`: the `structure` tree.
- One CSV per table.

---

## 12. How options combine

- **`--view` and `--network-view` with `search`**:
  - `--view` limits DNS records (A, PTR, Host…) to one view.
  - `--network-view` limits IPAM and DHCP.
  - They can be used together: `infoblox-audit search -hf hosts.txt --view interna --network-view default`.
- **`--type` and `--view`** also add up: `search -hf hosts.txt --type dns --view external`
  searches only DNS, and only in the external view.
- **`--format json`**:
  - Without `-o`, or with `-o -`, it prints JSON to the screen, ready to pipe into `jq`.
  - With `-o file.json` it saves it and creates the folder if needed.
  - It always has `meta`, `summary` and `sections`. `search` adds `results` with every
    field of each object, and `audit` adds `findings`.
  ```bash
  infoblox-audit search -hf hosts.txt --format json | jq -r '.sections.results[] | select(.type=="DNS") | .name'
  infoblox-audit audit --format json | jq '.findings[] | select(.severity=="CRIT")'
  ```
- **`--format csv -o folder`** writes one CSV per table, for example `search_results.csv`
  and `search_entries.csv`. They use the same headers as the table and are UTF-8 with a BOM,
  so Excel opens accents correctly.
- **`--filter`** (in `ipam` over every column, in `dns` over the zone name) is applied after
  `--network-view`, `--view` and `--min-util`, so they all add up:
  `ipam --network-view default --filter CDMX --min-util 80 --format csv -o cdmx`.

| Filter | info | structure | ipam | dhcp | dns | search | audit | report |
|---|---|---|---|---|---|---|---|---|
| `--view` | | DNS | | | yes | DNS | DNS | DNS |
| `--network-view` | | IPAM | yes | yes | | IPAM/DHCP | IPAM/DHCP | IPAM/DHCP |
| `--type` | | | | | | dns/ipam/dhcp | grid/dns/ipam/dhcp | grid/dns/ipam/dhcp |
| `--filter` | | | yes | | zones | | | |
| `--min-util` | | | yes | ranges | | | | |

---

## 13. Quick recipes and common problems

| I want to… | Command |
|---|---|
| Test the connection and version | `infoblox-audit info --url gm -u user` |
| Work without typing commands | `infoblox-audit --url gm` |
| Check a list of devices | `infoblox-audit search -hf devices.txt` |
| See which devices in the list do not exist | `search -hf devices.txt` and look for `Results = 0` in "Entries searched" |
| DNS only, for a list | `search -hf devices.txt --type dns` |
| Find where a MAC is | `search 0050.569a.0102` |
| Networks filling up | `ipam --min-util 80 --no-containers` |
| Only urgent DHCP problems | `audit --type dhcp --min-severity CRIT` |
| A report to hand in | `report --out audit_$(date +%F)` |
| Paste a table into a ticket or Markdown | add `--table-style github` |

| Symptom | Cause and fix |
|---|---|
| `Authentication failed (401)` | Wrong user or password, or the user has no API permission |
| `TLS error` | Internal CA certificate: `export INFOBLOX_CA_BUNDLE=/path/ca.pem`; in a lab, `-k` |
| `Missing user` in a script | With no terminal it cannot ask: pass `-u` or `INFOBLOX_USER` |
| `N query(ies) failed` | A query failed (permissions or version). The rest is valid; `-v` shows which one |
| Empty column | Your WAPI version lacks that field; `-v` says so |
| Too slow | Use `--type`, `--view` / `--network-view` or `--limit`; avoid `--count-records`, `--leases` and `--deep` |
