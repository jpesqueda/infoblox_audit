# infoblox-audit

**English** | [Español](README.es.md)

[![CI](https://github.com/jpesqueda/infoblox_audit/actions/workflows/ci.yml/badge.svg)](https://github.com/jpesqueda/infoblox_audit/actions/workflows/ci.yml)

Command-line tool to **audit Infoblox NIOS through WAPI, read-only**: see the Grid
structure, search IPAM, DHCP and DNS (one entry or a whole hostfile), get audit findings
and an HTML/JSON/CSV report. It only sends `GET` requests.

Usage guide with an example of every option: [GUIDE.md](GUIDE.md) (English) and [GUIA.md](GUIA.md) (Spanish).

## Install

```bash
pip install infoblox-audit        # or: pipx install infoblox-audit
infoblox-audit --version
```

From source, without installing:

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python infoblox_audit.py --version
```

## Quick start

Interactive: it asks for the user, the password (hidden) and the mode, and keeps asking
for a new mode until you type `quit`.

```
$ infoblox-audit --url gm.example.com
infoblox-audit 1.0.2 · interactive mode (type 'quit' or press Ctrl+C to exit)
Username: auditor_ro
Password:
Connected to https://gm.example.com · WAPI v2.12.3

Mode [search, structure, ipam, dhcp, dns, audit, report, info, quit] [search]: search
Query: FQDN, IP, MAC or text (several separated by spaces), or @file for a hostfile: @hosts.txt
Type filter (all, dns, ipam, dhcp) [all]: dns,dhcp
Also use WAPI Global Search? (y/N) [n]:
```

Direct:

```bash
infoblox-audit search -hf hosts.txt --type dns,dhcp --url gm.example.com -u auditor_ro
```

```
Results for 3 entries (10)
+--------+--------------------+--------------------------+--------------------+--------------------+--------------------+---------------------------------+---------+
| Type   | Query              | Name                     | Object             | Matched property   | Matched Value      | IP Address / Date               | View    |
|--------+--------------------+--------------------------+--------------------+--------------------+--------------------+---------------------------------+---------|
| DNS    | peskicorp.peski.mx | peskicorp.peski.mx       | A Record           | Name               | peskicorp.peski.mx | 10.20.30.40                     | default |
| DNS    | peskicorp.peski.mx | 40.30.20.10.in-addr.arpa | PTR Record         | Domain Name        | peskicorp.peski.mx | 10.20.30.40                     | default |
| DHCP   | peskicorp.peski.mx | peskicorp                | DHCP Lease         | Client Hostname    | peskicorp          | 10.20.30.120 (2025-12-06 05:46) | default |
| DNS    | aa:bb:cc:dd:ee:01  | srv.peski.mx             | Host Record        | MAC Address        | aa:bb:cc:dd:ee:01  | 10.50.0.5                       | default |
| DHCP   | aa:bb:cc:dd:ee:01  | impresora                | Fixed Address      | MAC Address        | aa:bb:cc:dd:ee:01  | 10.20.30.5                      | default |
...
```

## Configuration

Priority: command-line options, then environment variables, then `~/.infoblox.ini`.

| Option | Environment | INI key | Notes |
|---|---|---|---|
| `--url` | `INFOBLOX_URL` | `url` | Grid Master; `https://` is added if missing |
| `-u, --user` | `INFOBLOX_USER` | `user` | Prompted for if missing (interactive terminal) |
| `-p, --password` | `INFOBLOX_PASSWORD` | `password` | Prompted for (hidden) if missing. `-p` alone forces the prompt. Avoid `-p secret`: it stays in your shell history |
| `--wapi-version` | `INFOBLOX_WAPI_VERSION` | `wapi_version` | `auto` (default) picks the highest version the Grid supports |
| `-k, --insecure` | `INFOBLOX_VERIFY_SSL=false` | `verify_ssl` | Lab only |
| | `INFOBLOX_CA_BUNDLE` | `ca_bundle` | CA certificate of the Grid |
| `--timeout` | `INFOBLOX_TIMEOUT` | `timeout` | Seconds, default 60 |

Copy `infoblox.ini.example` to `~/.infoblox.ini` (`chmod 600`). Use a **read-only** API
user. If the user cannot read some object, that query is reported and the rest goes on.

## Commands

| Command | What it shows |
|---|---|
| `info` | WAPI version, Grid name, members: IP, role, platform, hardware, HA, NIOS version, DNS/DHCP on/off, node status and failed services |
| `structure` | Tree: members, network views, containers, networks and ranges (utilization and DHCP server), DNS views and zones by type |
| `ipam` | IPv4/IPv6 containers and networks with utilization, DHCP members, comment and extensible attributes; network views |
| `dhcp` | DHCP members, ranges (server/failover, utilization), failover, shared networks, networks with DHCP, fixed addresses per network; `--fixed`, `--leases` |
| `dns` | Views, authoritative/forward/delegated/stub zones with primaries/secondaries/NS group, NS groups; `--zone X` lists records; `--count-records` |
| `search` | One or many FQDNs, IPs, MACs, OUIs or text, or `-hf FILE`; `--type dns,ipam,dhcp`; `--global` adds the WAPI Global Search |
| `audit` | Findings with severity CRIT/WARN/INFO; `--type grid,dns,ipam,dhcp` |
| `report` | Everything in a folder: `report.html`, `infoblox_audit.json`, `structure.txt` and one CSV per table |

Options common to every command (they can go before or after the command):
`--view`, `--network-view`, `--format table|json|csv`, `-o/--output`, `--limit`,
`--width`, `--table-style` (any tabulate style: `psql` default, `grid`, `github`,
`simple`, `fancy_grid`…) and `-v/--verbose`.

```bash
infoblox-audit info
infoblox-audit structure --network-view default --depth 2 --no-ranges
infoblox-audit ipam --min-util 80 --filter 'Site=CDMX'
infoblox-audit dhcp --leases
infoblox-audit dns --zone example.com --view default
infoblox-audit search host.example.com 10.20.30.40 0050.56aa.bbcc
infoblox-audit search -hf /etc/hosts --type dns
infoblox-audit audit --type dhcp,ipam --min-severity WARN
infoblox-audit report --out ./infoblox_report
infoblox-audit search -hf hosts.txt --format csv -o results/
```

## Search

The entry type is detected automatically:

| Entry | Queries |
|---|---|
| FQDN | A, AAAA, Host, CNAME (alias and target), PTR, MX, TXT, SRV, zone, leases by hostname; then every IP found |
| IP (v4/v6) | IPAM status, A/AAAA, Host, PTR, fixed address, lease, containing network |
| MAC (`aa:bb:cc:dd:ee:ff`, `AA-BB-…`, `aabb.ccdd.eeff`, `aabbccddeeff`) | fixed addresses, leases, IPAM, Host records, MAC filters; then every IP found (`--no-follow` to skip) |
| Partial MAC / OUI (`00:50:56`) | fixed addresses, leases and MAC filters starting with it |
| Text | WAPI Global Search |

**Hostfile** (`-hf/--hostfile`): one entry per line, `#` comments, blank lines ignored.
A line with several tokens adds each one, so `/etc/hosts` works as is (localhost and
loopback/multicast addresses are skipped). `-hf -` reads stdin.

**Columns**: `Type` (DNS, IPAM or DHCP: the section where the row was found), `Query`
(only with several entries), `Name`, `Object`, `Matched property`, `Matched Value`,
`IP Address / Date`, `Comment`, `View`. `--layout classic` shows
Type / Object type / Name / Value / View instead.

**`--type`** keeps only the given sections and also skips the queries of the others, so
it is faster.

**Global Search fallback**: if the specific lookups of an entry find nothing (for example
a record type they do not cover, or a partial name), the tool asks the WAPI Global Search,
which matches partially across every object type, like the Grid Manager search bar.
`--no-fallback` turns this off; `--global` always adds it.

**Progress and timing**: while it runs, a green `rich` progress bar
(`Progress : ━━━━━━━━━━╺━━━━━━━━  50%`) is shown on stderr (only on a
terminal, so JSON/CSV and pipes stay clean; `--no-progress` hides it). At the end it prints
`Completed in 4.37 s (41 WAPI queries)`; the JSON has `meta.elapsed_seconds`.

## Audit checks

- **GRID**: node `FAILED/OFFLINE` (CRIT) or `WARNING`; services (DNS, DHCP, NTP…) in `FAILED/WARNING`.
- **IPAM**: networks ≥ `--crit` (CRIT) / ≥ `--warn` (WARN); containers almost full; networks at 0 % (possibly orphaned); disabled networks; networks without comment or extensible attributes; with `--deep`, IP conflicts in the first `--deep-max` networks.
- **DHCP**: ranges ≥ thresholds; ranges without a server; ranges pointing to a missing failover association; disabled ranges; networks with a DHCP member but no range; duplicate MAC across fixed addresses.
- **DNS**: authoritative zones without primary or NS group; zones with a single server; disabled or locked zones; forward zones without forwarders; DNS views without zones.

## WAPI version compatibility

- `auto` reads `/wapi/vX/?_schema` and uses the highest supported version; an unsupported
  requested version falls back to the closest lower one, with a warning.
- Before asking for extra fields it reads each object's `_schema` and **drops the fields
  your version lacks** (listed in the JSON under `meta.unsupported_fields`).
- Objects your version does not have (e.g. `zone_stub`) are skipped.
- Large results are paged (`_paging`); objects without paging are retried without it.
- A failed query never stops the tool: it is counted and shown with `-v`.

## Notes

- `utilization` and `dhcp_utilization` come from WAPI in tenths of a percent (425 = 42.5 %);
  the tool shows percentages.
- The Grid Master role comes from the member `upgrade_group`, the NIOS version from
  `upgradestatus`; if your user cannot read that object the column is empty.
- `tabulate` is a dependency; without it the tool falls back to a built-in table renderer.
- `rich` draws the progress bar; without it the tool uses a plain-text bar.
- Tested against a simulated WAPI, not a live Grid. If a field or filter behaves
  differently on your version, run with `-v` and open an issue with the warning.

## Tests

The search mode has a test suite that runs against an in-memory Grid
(`tests/fake_wapi.py`) applying the WAPI rules on `_max_results`, paging,
regex escaping and case. No real Infoblox is needed. CI runs it on every push.

```bash
pip install -r requirements.txt pytest
python -m pytest -v
```

## Releasing

Releases are automated. To publish a new version:

1. Bump `__version__` in `infoblox_audit.py` (e.g. `1.0.2`) and push to `main`.
2. When CI passes, the `publish.yml` workflow sees that tag `v1.0.2` does not exist yet,
   publishes the package to [PyPI](https://pypi.org/project/infoblox-audit/) via Trusted
   Publishing, and then creates the `v1.0.2` tag and GitHub release with generated notes.

Pushes that do not change the version do nothing. To retry a failed release, run the
*Publicar en PyPI* workflow manually from the Actions tab on `main`.

## License

MIT
