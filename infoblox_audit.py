#!/usr/bin/env python3
"""
infoblox-audit - Read-only audit of Infoblox NIOS through the WAPI REST API.

Commands:
    info       WAPI version, Grid and members (with service status)
    structure  Grid tree: members, network views, containers, networks,
               ranges, DNS views and zones
    ipam       Networks and containers with utilization and extensible attributes
    dhcp       Ranges, failover, DHCP members, fixed addresses, leases
    dns        DNS views, zones (auth/forward/delegated/stub), NS groups, records
    search     Search by FQDN, IP, MAC or text, one entry or a hostfile
    audit      Findings: high utilization, failed services, disabled objects,
               ranges without a server, data hygiene...
    report     Everything above into a folder: HTML + JSON + CSV

Run it with no command to use the interactive mode:
    infoblox-audit --url gm.example.com

Examples:
    infoblox-audit info --url gm.example.com -u auditor_ro
    infoblox-audit structure --network-view default
    infoblox-audit search host.example.com 10.20.30.40 aa:bb:cc:dd:ee:ff
    infoblox-audit search -hf hosts.txt --type dns,dhcp
    infoblox-audit audit --type dhcp --min-severity WARN
    infoblox-audit report --out ./infoblox_report

Configuration (priority): command-line options > INFOBLOX_* environment
variables > ~/.infoblox.ini ([infoblox] section). A missing user or password
is prompted for (the password is never echoed). Every request is a GET: the
tool never changes anything on the Grid.
"""

from __future__ import annotations

import argparse
import configparser
import csv
import getpass
import html
import ipaddress
import json
import os
import re
import sys
import time
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Iterable

import requests

try:
    from tabulate import tabulate as _tabulate
except ImportError:  # tabulate is optional: there is a built-in fallback
    _tabulate = None

try:  # rich draws the progress bar; without it a plain-text bar is used
    import rich.progress as _rp_cols
    from rich.console import Console as _RichConsole
    from rich.progress import Progress as _RichProgress
except ImportError:
    _rp_cols = _RichConsole = _RichProgress = None

__version__ = "1.0.3"
PROG = "infoblox-audit"
DEFAULT_WAPI_VERSION = "auto"
FALLBACK_WAPI_VERSION = "2.12"
DEFAULT_TIMEOUT = 60
PAGE_SIZE = 1000
NO_PAGING = {"search"}   # WAPI refuses _paging on these objects
DEFAULT_LIMIT = 100000
SECTIONS = ("dns", "ipam", "dhcp")             # values accepted by search --type
AUDIT_AREAS = ("grid", "dns", "ipam", "dhcp")  # values accepted by audit --type
PROMPT = "\0prompt"                            # -p given without a value


# ==========================================================================
# Configuration
# ==========================================================================

def _truthy(value: str | None, default: bool = True) -> bool:
    if value is None or value == "":
        return default
    return value.strip().lower() not in ("0", "false", "no", "off")


def _ask(prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    try:
        val = input(f"{prompt}{suffix}: ").strip()
    except EOFError:
        val = ""
    return val or default


def load_config(args: argparse.Namespace, interactive: bool = False) -> dict[str, Any]:
    ini = configparser.ConfigParser()
    ini_path = args.config or os.path.expanduser("~/.infoblox.ini")
    if os.path.exists(ini_path):
        ini.read(ini_path)
    sec = ini["infoblox"] if ini.has_section("infoblox") else {}

    def pick(cli_val, env_names, ini_keys, default=None):
        if cli_val not in (None, ""):
            return cli_val
        for env in env_names:
            if os.environ.get(env):
                return os.environ[env]
        for key in ini_keys:
            if sec and sec.get(key):
                return sec.get(key)
        return default

    can_ask = interactive or sys.stdin.isatty()
    url = pick(args.url, ["INFOBLOX_URL", "INFOBLOX_HOST"], ["url", "host"])
    if not url and can_ask:
        url = _ask("Infoblox URL (Grid Master)")
    if not url:
        sys.exit("Missing Grid Master URL: use --url, INFOBLOX_URL or ~/.infoblox.ini")

    user = pick(args.user, ["INFOBLOX_USER"], ["user"])
    if not user and can_ask:
        user = _ask("Username")
    if not user:
        sys.exit("Missing user: use -u/--user, INFOBLOX_USER or ~/.infoblox.ini")

    if args.password == PROMPT:
        password = None
    else:
        password = pick(args.password, ["INFOBLOX_PASSWORD"], ["password"])
    if not password:
        password = getpass.getpass("Password: ")

    version = pick(args.wapi_version, ["INFOBLOX_WAPI_VERSION"], ["wapi_version"],
                   DEFAULT_WAPI_VERSION)
    ca_bundle = pick(None, ["INFOBLOX_CA_BUNDLE"], ["ca_bundle"])
    verify: bool | str = _truthy(pick(None, ["INFOBLOX_VERIFY_SSL"], ["verify_ssl"]))
    if args.insecure:
        verify = False
    elif verify and ca_bundle:
        verify = ca_bundle

    return {"url": url, "user": user, "password": password,
            "version": str(version).lstrip("vV"), "verify": verify,
            "timeout": int(pick(args.timeout, ["INFOBLOX_TIMEOUT"], ["timeout"],
                                DEFAULT_TIMEOUT))}


# ==========================================================================
# Read-only WAPI client, tolerant of version differences
# ==========================================================================

class WapiError(Exception):
    def __init__(self, msg: str, status: int = 0):
        super().__init__(msg)
        self.status = status


def _vtuple(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", str(v)))


def normalize_url(url: str) -> str:
    url = url.strip().rstrip("/")
    if not re.match(r"^https?://", url, re.I):
        url = f"https://{url}"
    return re.sub(r"/wapi(/v[\d.]+)?/?$", "", url)


class Wapi:
    """GET only. Detects the WAPI version, drops fields the version does not
    support (via _schema) and pages through large result sets."""

    def __init__(self, url: str, user: str, password: str, version: str,
                 verify: bool | str = True, timeout: int = DEFAULT_TIMEOUT,
                 verbose: bool = False):
        self.url = normalize_url(url)
        self.root = f"{self.url}/wapi"
        self.s = requests.Session()
        self.s.auth = (user, password)
        self.s.verify = verify
        self.s.headers["Accept"] = "application/json"
        self.s.headers["User-Agent"] = f"{PROG}/{__version__}"
        self.timeout = timeout
        self.verbose = verbose
        self.requested_version = version
        self.version = version if version != "auto" else FALLBACK_WAPI_VERSION
        self.supported_versions: list[str] = []
        self.supported_objects: set[str] | None = None
        self._schema: dict[str, set[str] | None] = {}
        self.dropped_fields: dict[str, set[str]] = defaultdict(set)
        self.truncated: dict[str, int] = {}   # objtype -> limit that was reached
        self.search_ci_ok: bool | None = None  # Grid accepts 'search_string~:'?
        if verify is False:
            import urllib3
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    @property
    def base(self) -> str:
        return f"{self.root}/v{self.version}"

    def _log(self, msg: str):
        if self.verbose:
            print(f"[wapi] {msg}", file=sys.stderr)

    def _raw(self, url: str, params: dict | None = None) -> Any:
        r = self.s.get(url, params=params, timeout=self.timeout)
        if r.status_code == 401:
            raise WapiError("401 unauthorized: check user and password", 401)
        if not r.ok:
            try:
                msg = r.json().get("text") or r.text
            except ValueError:
                msg = r.text
            raise WapiError(f"HTTP {r.status_code}: {msg.strip()[:300]}", r.status_code)
        try:
            return r.json()
        except ValueError:
            raise WapiError(f"Non-JSON response from {url}")

    # ---- version ----
    def negotiate(self) -> str:
        """Ask the Grid which WAPI versions it supports and pick one."""
        info = None
        for v in dict.fromkeys([self.version, FALLBACK_WAPI_VERSION, "2.5", "1.0"]):
            try:
                info = self._raw(f"{self.root}/v{v}/", {"_schema": "1"})
                break
            except WapiError as e:
                if e.status == 401:
                    raise
                self._log(f"_schema on v{v} failed: {e}")
        if not info:
            self._log(f"Could not read _schema; using v{self.version}")
            return self.version
        self.supported_versions = sorted(info.get("supported_versions", []), key=_vtuple)
        if self.supported_versions:
            if self.requested_version == "auto":
                self.version = self.supported_versions[-1]
            elif self.requested_version not in self.supported_versions:
                older = [v for v in self.supported_versions
                         if _vtuple(v) <= _vtuple(self.requested_version)]
                new = older[-1] if older else self.supported_versions[-1]
                print(f"[warning] The Grid does not support WAPI v{self.requested_version}; "
                      f"using v{new}", file=sys.stderr)
                self.version = new
        try:
            objs = self._raw(f"{self.base}/", {"_schema": "1"}).get("supported_objects")
            self.supported_objects = set(objs) if objs else None
        except WapiError as e:
            self._log(f"supported_objects not available: {e}")
        return self.version

    def supports(self, objtype: str) -> bool:
        return self.supported_objects is None or objtype in self.supported_objects

    def fields_of(self, objtype: str) -> set[str] | None:
        if objtype not in self._schema:
            try:
                sch = self._raw(f"{self.base}/{objtype}", {"_schema": "1"})
                self._schema[objtype] = {f["name"] for f in sch.get("fields", [])
                                         if "r" in f.get("supports", "r")}
            except WapiError as e:
                self._log(f"_schema of {objtype} not available: {e}")
                self._schema[objtype] = None
        return self._schema[objtype]

    # ---- read ----
    def get(self, objtype: str, params: dict[str, Any] | None = None,
            fields: Iterable[str] | None = None, limit: int = DEFAULT_LIMIT) -> list[dict]:
        if not self.supports(objtype):
            raise WapiError(f"{objtype}: object not supported by WAPI v{self.version}")
        p = dict(params or {})
        fields = list(fields or [])
        if fields:
            known = self.fields_of(objtype)
            if known is not None:
                drop = [f for f in fields if f not in known]
                if drop:
                    self.dropped_fields[objtype].update(drop)
                    self._log(f"{objtype}: ignoring unsupported fields: {drop}")
                fields = [f for f in fields if f in known]
            if fields:
                p["_return_fields+"] = ",".join(fields)
        try:
            return self._paged(objtype, p, limit)
        except WapiError as e:
            msg = str(e).lower()
            if e.status == 400 and "_return_fields+" in p and (
                    "field" in msg or "unknown argument" in msg):
                self._log(f"{objtype}: retrying without extra fields ({e})")
                p.pop("_return_fields+")
                return self._paged(objtype, p, limit)
            raise WapiError(f"{objtype}: {e}", e.status)

    def _paged(self, objtype: str, p: dict, limit: int) -> list[dict]:
        url = f"{self.base}/{objtype}"
        if _vtuple(self.version) >= (1, 5) and objtype not in NO_PAGING:
            q = dict(p, _paging="1", _return_as_object="1",
                     _max_results=min(PAGE_SIZE, limit))
            try:
                out: list[dict] = []
                data = self._raw(url, q)
                while True:
                    out.extend(data.get("result", []) if isinstance(data, dict) else data)
                    nxt = data.get("next_page_id") if isinstance(data, dict) else None
                    if not nxt or len(out) >= limit:
                        if nxt:
                            self.truncated[objtype] = limit
                        return out[:limit]
                    data = self._raw(url, {"_page_id": nxt})
            except WapiError as e:
                if e.status != 400 or "pag" not in str(e).lower():
                    raise
                self._log(f"{objtype}: no paging ({e})")
        # Without paging. WAPI semantics: a POSITIVE _max_results truncates the
        # result; a NEGATIVE one (and the default, -1000) makes the whole query
        # fail with HTTP 400 when there are more objects. Ask for one extra
        # object so a truncation can be detected and reported.
        data = self._raw(url, dict(p, _max_results=abs(limit) + 1))
        if isinstance(data, dict):
            data = data.get("result", [data])
        if len(data) > limit:
            self.truncated[objtype] = limit
            data = data[:limit]
        return data


# ==========================================================================
# Helpers
# ==========================================================================

def _first(obj: dict, *keys, default=""):
    for k in keys:
        v = obj.get(k)
        if v not in (None, "", []):
            return v
    return default


def _clean(obj: dict, drop=("_ref",)) -> dict:
    return {k: v for k, v in obj.items() if k not in drop and v not in (None, "", [], {})}


def ea_str(ea: dict | None) -> str:
    """{'Site': {'value': 'MX'}} -> 'Site=MX'"""
    if not ea:
        return ""
    parts = []
    for k, v in ea.items():
        val = v.get("value") if isinstance(v, dict) else v
        if isinstance(val, list):
            val = "|".join(map(str, val))
        parts.append(f"{k}={val}")
    return "; ".join(parts)


def util_pct(v) -> float | None:
    """WAPI returns 'utilization' in tenths of a percent (425 = 42.5%)."""
    if v in (None, ""):
        return None
    try:
        return round(float(v) / 10.0, 1)
    except (TypeError, ValueError):
        return None


def member_name(m) -> str:
    if isinstance(m, dict):
        name = _first(m, "name", "host_name", default="")
        addr = _first(m, "address", "ipv4addr", "ipv6addr", default="")
        if name and addr and addr != name:
            return f"{name} ({addr})"
        return name or addr
    return str(m or "")


def members_str(lst) -> str:
    if not lst:
        return ""
    if isinstance(lst, dict):
        lst = [lst]
    return ", ".join(member_name(m) for m in lst)


def objtype_from_ref(ref: str) -> str:
    return ref.split("/", 1)[0] if ref else ""


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def yes(v) -> str:
    return "yes" if v else ""


def parse_types(value: str | None, allowed: tuple[str, ...]) -> set[str] | None:
    """'dns,dhcp' -> {'dns','dhcp'}; None or 'all' -> None (no filter)."""
    if not value:
        return None
    out = set()
    for t in re.split(r"[,\s]+", value.strip().lower()):
        if not t:
            continue
        if t == "all":
            return None
        if t not in allowed:
            sys.exit(f"Invalid --type '{t}'. Use: {', '.join(allowed)} (comma-separated) or all")
        out.add(t)
    return out or None


# ==========================================================================
# Output model shared by every command
# ==========================================================================

@dataclass
class Section:
    name: str
    columns: list[str]
    rows: list[dict]
    title: str = ""
    headers: dict = field(default_factory=dict)   # column -> visible header


@dataclass
class Finding:
    severity: str    # CRIT | WARN | INFO
    type: str        # GRID | IPAM | DHCP | DNS
    check: str
    object: str
    detail: str
    view: str = ""


@dataclass
class Result:
    command: str
    sections: list[Section] = field(default_factory=list)
    tree: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    summary: dict = field(default_factory=dict)

    def add(self, name, columns, rows, title="", headers=None):
        self.sections.append(Section(name, columns, rows, title or name, headers or {}))


# ==========================================================================
# Collector: runs the queries and never stops on a single failure
# ==========================================================================

class Progress:
    """Progress bar on stderr, drawn with rich.progress ("Progress : ━━━━━━ 75%").
    It only draws when stderr is a terminal, so piped output, JSON and CSV stay
    clean. Without rich installed it falls back to a plain-text bar."""

    WIDTH = 30

    def __init__(self, enabled: bool = True, label: str = ""):
        self.enabled = enabled and sys.stderr.isatty()
        self.label = label
        self.total = 0
        self.done = 0
        self.current = ""
        self.queries = 0
        self.start = time.monotonic()
        self._rp = None          # rich Progress while it is on screen
        self._task = None
        self._last = 0.0
        self._shown = False

    # ---- public API -----------------------------------------------------
    def begin(self, total: int, label: str = ""):
        self.total, self.done = total, 0
        if label:
            self.label = label
        self.draw(force=True)

    def step(self, current: str):
        self.current = current
        self.draw(force=True)

    def advance(self):
        self.done += 1
        self.draw(force=True)

    def tick(self, what: str = ""):
        self.queries += 1
        self.draw()

    def clear(self):
        if self._rp is not None:
            self._rp.stop()      # transient: the bar disappears
            self._rp = self._task = None
        if self._shown:
            sys.stderr.write("\r" + " " * max(40, _term_cols() - 1) + "\r")
            sys.stderr.flush()
            self._shown = False

    # ---- drawing ----------------------------------------------------------
    def _info(self) -> str:
        parts = [f"{self.done}/{self.total}"] if self.total else []
        parts.append(f"{self.queries} queries")
        if self.current:
            parts.append(self.current)
        return " · ".join(parts)

    def draw(self, force: bool = False):
        if not self.enabled:
            return
        if _RichProgress is not None:
            self._draw_rich()
            return
        now = time.monotonic()
        if not force and now - self._last < 0.1:
            return
        self._last = now
        if self.total:
            filled = int(self.WIDTH * self.done / self.total)
            bar = "#" * filled + "-" * (self.WIDTH - filled)
            head = f"[{bar}] {100 * self.done / self.total:3.0f}%"
        else:
            head = "[" + "".join("#" if (i - self.queries) % 10 < 3 else "-"
                                 for i in range(self.WIDTH)) + "]"
        line = f"Progress : {head} {now - self.start:.1f}s {self._info()}"
        cols = max(40, _term_cols() - 1)
        sys.stderr.write("\r" + line[:cols].ljust(cols))
        sys.stderr.flush()
        self._shown = True

    def _draw_rich(self):
        if self._rp is None:
            self._rp = _RichProgress(
                _rp_cols.TextColumn("[green]Progress :"),
                _rp_cols.BarColumn(bar_width=self.WIDTH + 10, complete_style="green",
                                   finished_style="green", pulse_style="green"),
                _rp_cols.TaskProgressColumn(text_format="[green]{task.percentage:>3.0f}%"),
                _rp_cols.TimeElapsedColumn(),
                _rp_cols.TextColumn("[dim]{task.fields[info]}"),
                console=_RichConsole(stderr=True), transient=True)
            self._rp.start()
            self._task = self._rp.add_task(self.label, total=self.total or None,
                                           completed=self.done, info=self._info())
            return
        self._rp.update(self._task, total=self.total or None, completed=self.done,
                        info=self._info())


def _term_cols() -> int:
    try:
        return os.get_terminal_size(sys.stderr.fileno()).columns
    except (OSError, ValueError):
        return 80


def _elapsed_text(c) -> str:
    n = c.progress.queries
    return f"Completed in {fmt_elapsed(c.elapsed)} ({n} WAPI quer{'y' if n == 1 else 'ies'})"


def fmt_elapsed(sec: float) -> str:
    if sec < 60:
        return f"{sec:.2f} s"
    m, s_ = divmod(sec, 60)
    if m < 60:
        return f"{int(m)} min {s_:.1f} s"
    h, m = divmod(int(m), 60)
    return f"{h} h {m} min {s_:.0f} s"


class Collector:
    def __init__(self, wapi: Wapi, view: str | None = None,
                 network_view: str | None = None, limit: int = DEFAULT_LIMIT,
                 verbose: bool = False):
        self.w = wapi
        self.view = view
        self.network_view = network_view
        self.limit = limit
        self.verbose = verbose
        self.errors: list[str] = []
        self._cache: dict[str, list[dict]] = {}
        self.progress = Progress(enabled=False)
        self.elapsed: float | None = None

    def q(self, objtype, params=None, fields=None, optional=False, limit=None):
        self.progress.tick(objtype)
        try:
            return self.w.get(objtype, params, fields, limit or self.limit)
        except (WapiError, requests.RequestException) as e:
            if isinstance(e, WapiError) and e.status == 401:
                raise
            if isinstance(e, requests.exceptions.SSLError):
                raise
            if not optional:
                self.errors.append(str(e))
            if self.verbose:
                self.progress.clear()
                print(f"[warning] {e}", file=sys.stderr)
            return []

    def _log_warn(self, msg: str):
        if self.verbose:
            self.progress.clear()
            print(f"[warning] {msg}", file=sys.stderr)

    def cached(self, key: str, fn: Callable[[], list[dict]]) -> list[dict]:
        if key not in self._cache:
            self._cache[key] = fn()
        return self._cache[key]

    def dnsp(self, extra=None):
        p = dict(extra or {})
        if self.view:
            p["view"] = self.view
        return p

    def netp(self, extra=None):
        p = dict(extra or {})
        if self.network_view:
            p["network_view"] = self.network_view
        return p

    # ---- Grid ----
    def grid(self):
        return self.cached("grid", lambda: self.q("grid", fields=["name"], optional=True))

    def members(self):
        return self.cached("member", lambda: self.q("member", fields=[
            "host_name", "vip_setting", "ipv6_setting", "platform", "node_info",
            "master_candidate", "enable_ha", "upgrade_group", "comment",
            "config_addr_type", "service_type_configuration", "extattrs"]))

    def member_dns(self):
        return self.cached("member:dns", lambda: self.q(
            "member:dns", fields=["host_name", "enable_dns"], optional=True))

    def member_dhcp(self):
        return self.cached("member:dhcpproperties", lambda: self.q(
            "member:dhcpproperties", fields=["host_name", "enable_dhcp"], optional=True))

    def upgradestatus(self):
        return self.cached("upgradestatus", lambda: self.q(
            "upgradestatus", fields=["member", "current_version", "type", "grid_state"],
            optional=True))

    # ---- IPAM ----
    def network_views(self):
        return self.cached("networkview", lambda: self.q(
            "networkview", fields=["name", "is_default", "comment", "associated_dns_views",
                                   "extattrs"]))

    def containers(self, v6=False):
        ot = "ipv6networkcontainer" if v6 else "networkcontainer"
        f = (["network", "network_view", "comment", "extattrs"] if v6 else
             ["network", "network_view", "comment", "extattrs", "utilization"])
        return self.cached(ot, lambda: self.q(ot, self.netp(), fields=f, optional=v6))

    def networks(self, v6=False):
        ot = "ipv6network" if v6 else "network"
        f = ["network", "network_view", "comment", "extattrs", "disable", "members",
             "options", "utilization", "dhcp_utilization", "total_hosts",
             "dynamic_hosts", "static_hosts", "vlans", "enable_discovery"]
        if v6:
            f = ["network", "network_view", "comment", "extattrs", "disable", "members"]
        return self.cached(ot, lambda: self.q(ot, self.netp(), fields=f, optional=v6))

    def ranges(self, v6=False):
        ot = "ipv6range" if v6 else "range"
        f = ["start_addr", "end_addr", "network", "network_view", "name", "comment",
             "disable", "member", "server_association_type", "failover_association",
             "ms_server", "dhcp_utilization", "dhcp_utilization_status",
             "total_hosts", "dynamic_hosts", "static_hosts", "extattrs"]
        if v6:
            f = ["start_addr", "end_addr", "network", "network_view", "name", "comment",
                 "disable", "member", "server_association_type"]
        return self.cached(ot, lambda: self.q(ot, self.netp(), fields=f, optional=v6))

    def shared_networks(self):
        return self.cached("sharednetwork", lambda: self.q(
            "sharednetwork", self.netp(), fields=["name", "networks", "network_view",
                                                  "comment", "disable"], optional=True))

    def fixed_addresses(self):
        return self.cached("fixedaddress", lambda: self.q(
            "fixedaddress", self.netp(), fields=["ipv4addr", "mac", "name", "network",
                                                 "network_view", "comment", "disable",
                                                 "match_client"]))

    def failovers(self):
        return self.cached("dhcpfailover", lambda: self.q(
            "dhcpfailover", fields=["name", "primary", "secondary", "primary_server_type",
                                    "secondary_server_type", "load_balance_split",
                                    "max_response_delay", "comment"], optional=True))

    # ---- DNS ----
    def dns_views(self):
        return self.cached("view", lambda: self.q(
            "view", fields=["name", "is_default", "network_view", "comment",
                            "disable", "recursion", "match_clients", "extattrs"]))

    def zones_auth(self):
        return self.cached("zone_auth", lambda: self.q("zone_auth", self.dnsp(), fields=[
            "fqdn", "view", "zone_format", "ns_group", "grid_primary", "grid_secondaries",
            "external_primaries", "external_secondaries", "disable", "comment",
            "primary_type", "locked", "extattrs", "is_dnssec_enabled"]))

    def zones_forward(self):
        return self.cached("zone_forward", lambda: self.q("zone_forward", self.dnsp(), fields=[
            "fqdn", "view", "forward_to", "forwarding_servers", "forwarders_only",
            "disable", "comment", "ns_group"], optional=True))

    def zones_delegated(self):
        return self.cached("zone_delegated", lambda: self.q("zone_delegated", self.dnsp(), fields=[
            "fqdn", "view", "delegate_to", "disable", "comment", "locked"], optional=True))

    def zones_stub(self):
        return self.cached("zone_stub", lambda: self.q("zone_stub", self.dnsp(), fields=[
            "fqdn", "view", "stub_from", "stub_members", "disable", "comment"], optional=True))

    def ns_groups(self):
        return self.cached("nsgroup", lambda: self.q("nsgroup", fields=[
            "name", "grid_primary", "grid_secondaries", "external_primaries",
            "external_secondaries", "comment"], optional=True))

    def zone_records(self, zone, view=None, limit=None):
        p = {"zone": zone}
        if view or self.view:
            p["view"] = view or self.view
        return self.q("allrecords", p, fields=["name", "type", "address", "comment",
                                                "disabled", "ttl", "view", "zone", "creator"],
                      limit=limit)


# ==========================================================================
# Commands
# ==========================================================================

def _node_status(m: dict) -> tuple[str, list[str]]:
    """Return (node status, services with problems)."""
    node_states, bad = [], []
    for node in m.get("node_info", []) or []:
        for s in node.get("service_status", []) or []:
            svc, st = s.get("service", ""), s.get("status", "")
            if svc == "NODE_STATUS":
                node_states.append(st)
            elif st in ("FAILED", "WARNING", "OFFLINE"):
                bad.append(f"{svc}={st}")
    return (",".join(node_states) or "?"), bad


def _member_rows(c: Collector) -> list[dict]:
    dns_on = {d.get("host_name"): d.get("enable_dns") for d in c.member_dns()}
    dhcp_on = {d.get("host_name"): d.get("enable_dhcp") for d in c.member_dhcp()}
    versions = {}
    for u in c.upgradestatus():
        if u.get("member") and u.get("current_version"):
            versions[u["member"]] = u["current_version"]
    rows = []
    for m in c.members():
        hn = m.get("host_name", "")
        node, bad = _node_status(m)
        hw = ", ".join(sorted(filter(None, {(n.get("hwmodel") or n.get("hwtype") or "")
                                            for n in m.get("node_info", []) or []})))
        rows.append({
            "host_name": hn,
            "ipv4": (m.get("vip_setting") or {}).get("address", ""),
            "ipv6": (m.get("ipv6_setting") or {}).get("virtual_ip", ""),
            "role": "Grid Master" if m.get("upgrade_group") == "Grid Master" else (
                "GM candidate" if m.get("master_candidate") else "member"),
            "platform": m.get("platform", ""),
            "hardware": hw,
            "ha": "yes" if m.get("enable_ha") else "no",
            "nios": versions.get(hn, ""),
            "dns": {True: "on", False: "off"}.get(dns_on.get(hn), "?"),
            "dhcp": {True: "on", False: "off"}.get(dhcp_on.get(hn), "?"),
            "status": node,
            "alerts": ", ".join(bad),
            "comment": m.get("comment", ""),
        })
    return rows


MEMBER_COLS = ["host_name", "ipv4", "role", "platform", "hardware", "ha", "nios",
               "dns", "dhcp", "status", "alerts"]


def cmd_info(c: Collector, args) -> Result:
    r = Result("info")
    g = c.grid()
    r.summary = {
        "grid": (g[0].get("name") if g else "") or "",
        "wapi_version": c.w.version,
        "wapi_supported_versions": c.w.supported_versions,
    }
    r.add("members", MEMBER_COLS, _member_rows(c), "Grid members")
    return r


def _net_row(n: dict, kind: str) -> dict:
    return {
        "kind": kind,
        "network": n.get("network", ""),
        "network_view": n.get("network_view", ""),
        "util_%": util_pct(n.get("utilization")),
        "dhcp_util_%": util_pct(n.get("dhcp_utilization")),
        "hosts": n.get("total_hosts", ""),
        "dhcp_members": members_str(n.get("members")),
        "disabled": yes(n.get("disable")),
        "comment": n.get("comment", ""),
        "extattrs": ea_str(n.get("extattrs")),
    }


NET_COLS = ["kind", "network", "network_view", "util_%", "dhcp_util_%", "dhcp_members",
            "disabled", "comment", "extattrs"]


def _range_row(rg: dict) -> dict:
    srv = rg.get("server_association_type", "")
    target = {"MEMBER": member_name(rg.get("member")),
              "FAILOVER": rg.get("failover_association", ""),
              "MS_SERVER": member_name(rg.get("ms_server")),
              "MS_FAILOVER": rg.get("failover_association", "")}.get(srv, "")
    return {
        "range": f"{rg.get('start_addr', '')} - {rg.get('end_addr', '')}",
        "network": rg.get("network", ""),
        "network_view": rg.get("network_view", ""),
        "name": rg.get("name", ""),
        "server": f"{srv}: {target}" if target else (srv or ""),
        "util_%": util_pct(rg.get("dhcp_utilization")),
        "util_status": rg.get("dhcp_utilization_status", ""),
        "disabled": yes(rg.get("disable")),
        "comment": rg.get("comment", ""),
    }


RANGE_COLS = ["range", "network", "network_view", "name", "server", "util_%",
              "disabled", "comment"]


# ---------------- structure ----------------

def _ipnet(s: str):
    try:
        return ipaddress.ip_network(s, strict=False)
    except ValueError:
        return None


def build_ip_tree(containers: list[dict], networks: list[dict], ranges: list[dict]):
    """Nest containers/networks by CIDR. Returns (nodes, roots, children, ranges_by_net)."""
    nodes: dict[str, dict] = {}
    for kind, items in (("container", containers), ("network", networks)):
        for o in items:
            net = _ipnet(o.get("network", ""))
            if net is None:
                continue
            nodes[str(net)] = {"kind": kind, "net": net, "obj": o}
    children: dict[str, list[str]] = defaultdict(list)
    roots: list[str] = []
    for key, nd in nodes.items():
        net = nd["net"]
        parent = None
        for plen in range(net.prefixlen - 1, -1, -1):
            sup = str(net.supernet(new_prefix=plen))
            if sup in nodes and nodes[sup]["kind"] == "container":
                parent = sup
                break
        (children[parent] if parent else roots).append(key)

    def sk(k):
        return (nodes[k]["net"].version, nodes[k]["net"])
    roots.sort(key=sk)
    for k in children:
        children[k].sort(key=sk)
    by_net: dict[str, list[dict]] = defaultdict(list)
    for rg in ranges:
        by_net[str(_ipnet(rg.get("network", "")) or rg.get("network", ""))].append(rg)
    return nodes, roots, children, by_net


def _fmt_util(o: dict) -> str:
    u = util_pct(o.get("utilization"))
    return f" [{u}%]" if u is not None else ""


def cmd_structure(c: Collector, args) -> Result:
    r = Result("structure")
    t = r.tree
    g = c.grid()
    gname = (g[0].get("name") if g else "") or c.w.url
    t.append(f"Grid: {gname}   (WAPI v{c.w.version})")

    mrows = _member_rows(c)
    t.append(f"├── Members ({len(mrows)})")
    for i, m in enumerate(mrows):
        last = i == len(mrows) - 1
        svc = [s for s in ("dns", "dhcp") if m[s] == "on"]
        t.append(f"│   {'└──' if last else '├──'} {m['host_name']} {m['ipv4']} "
                 f"({m['role']}, {m['platform'] or '?'}"
                 f"{', HA' if m['ha'] == 'yes' else ''}) "
                 f"services: {','.join(svc) or '-'}  status: {m['status']}"
                 + (f"  ⚠ {m['alerts']}" if m['alerts'] else ""))
    r.add("members", MEMBER_COLS, mrows, "Members")

    nviews = c.network_views()
    if c.network_view:
        nviews = [v for v in nviews if v.get("name") == c.network_view] or \
                 [{"name": c.network_view}]
    conts = c.containers() + c.containers(v6=True)
    nets = c.networks() + c.networks(v6=True)
    rngs = c.ranges() + c.ranges(v6=True)
    t.append(f"├── IPAM / DHCP: {len(nviews)} network view(s), {len(conts)} containers, "
             f"{len(nets)} networks, {len(rngs)} ranges")
    max_depth = args.depth
    for vi, nv in enumerate(nviews):
        vname = nv.get("name", "")
        vlast = vi == len(nviews) - 1
        pv = "│   " + ("    " if vlast else "│   ")
        dnsv = nv.get("associated_dns_views") or []
        t.append(f"│   {'└──' if vlast else '├──'} Network view: {vname}"
                 f"{' (default)' if nv.get('is_default') else ''}"
                 + (f"  DNS views: {', '.join(dnsv)}" if dnsv else ""))
        vc = [x for x in conts if x.get("network_view", vname) == vname]
        vn = [x for x in nets if x.get("network_view", vname) == vname]
        vr = [x for x in rngs if x.get("network_view", vname) == vname]
        nodes, roots, children, by_net = build_ip_tree(vc, vn, vr)

        def walk(keys, prefix, depth):
            for i, k in enumerate(keys):
                nd = nodes[k]
                o = nd["obj"]
                last = i == len(keys) - 1
                kids = children.get(k, [])
                label = "[C]" if nd["kind"] == "container" else "[N]"
                cm = f"  # {o['comment']}" if o.get("comment") else ""
                dis = " (disabled)" if o.get("disable") else ""
                extra = ""
                if nd["kind"] == "network" and o.get("members"):
                    extra = f"  dhcp: {members_str(o.get('members'))}"
                t.append(f"{prefix}{'└──' if last else '├──'} {label} {k}{_fmt_util(o)}"
                         f"{dis}{extra}{cm}")
                np_ = prefix + ("    " if last else "│   ")
                if max_depth and depth + 1 >= max_depth:
                    if kids:
                        t.append(f"{np_}└── … {len(kids)} more object(s)")
                    continue
                if nd["kind"] == "network" and not args.no_ranges:
                    rl = by_net.get(k, [])
                    for j, rg in enumerate(rl):
                        rr = _range_row(rg)
                        rlast = j == len(rl) - 1 and not kids
                        ut = f" [{rr['util_%']}%]" if rr['util_%'] is not None else ""
                        t.append(f"{np_}{'└──' if rlast else '├──'} [R] {rr['range']}{ut}"
                                 f"  {rr['server']}{' (disabled)' if rr['disabled'] else ''}")
                walk(kids, np_, depth + 1)

        walk(roots, pv, 0)

    r.add("networks", NET_COLS,
          [_net_row(x, "container") for x in conts] + [_net_row(x, "network") for x in nets],
          "Containers and networks")
    r.add("ranges", RANGE_COLS, [_range_row(x) for x in rngs], "DHCP ranges")

    views = c.dns_views()
    if c.view:
        views = [v for v in views if v.get("name") == c.view] or [{"name": c.view}]
    zones = _all_zones(c)
    t.append(f"└── DNS: {len(views)} view(s), {len(zones)} zones")
    by_view: dict[str, list[dict]] = defaultdict(list)
    for z in zones:
        by_view[z["view"]].append(z)
    for vi, v in enumerate(views):
        vname = v.get("name", "")
        vlast = vi == len(views) - 1
        zl = sorted(by_view.get(vname, []), key=lambda z: (z["zone_type"], z["fqdn"]))
        t.append(f"    {'└──' if vlast else '├──'} DNS view: {vname}"
                 f"{' (default)' if v.get('is_default') else ''}"
                 f"  network view: {v.get('network_view', '')}  zones: {len(zl)}")
        pz = "    " + ("    " if vlast else "│   ")
        cnt = Counter(z["zone_type"] for z in zl)
        for ti, (ztype, n) in enumerate(sorted(cnt.items())):
            tz = [z for z in zl if z["zone_type"] == ztype]
            tlast = ti == len(cnt) - 1
            t.append(f"{pz}{'└──' if tlast else '├──'} {ztype} ({n})")
            pp = pz + ("    " if tlast else "│   ")
            show = tz if not args.max_zones else tz[:args.max_zones]
            for zi, z in enumerate(show):
                zlast = zi == len(show) - 1 and len(show) == len(tz)
                t.append(f"{pp}{'└──' if zlast else '├──'} {z['fqdn']}  {z['servers']}"
                         f"{' (disabled)' if z['disabled'] else ''}")
            if len(show) < len(tz):
                t.append(f"{pp}└── … {len(tz) - len(show)} more zone(s)")
    r.add("dns_views", ["name", "network_view", "is_default", "disabled", "comment"],
          [{"name": v.get("name", ""), "network_view": v.get("network_view", ""),
            "is_default": yes(v.get("is_default")), "disabled": yes(v.get("disable")),
            "comment": v.get("comment", "")} for v in views], "DNS views")
    r.add("zones", ZONE_COLS, _strip_raw(zones), "DNS zones")
    r.summary = {"members": len(mrows), "network_views": len(nviews),
                 "containers": len(conts), "networks": len(nets), "ranges": len(rngs),
                 "dns_views": len(views), "zones": len(zones)}
    return r


# ---------------- ipam ----------------

def cmd_ipam(c: Collector, args) -> Result:
    r = Result("ipam")
    rows = []
    if not args.no_containers:
        rows += [_net_row(x, "container") for x in c.containers()]
        rows += [_net_row(x, "container6") for x in c.containers(v6=True)]
    rows += [_net_row(x, "network") for x in c.networks()]
    rows += [_net_row(x, "network6") for x in c.networks(v6=True)]
    if args.min_util is not None:
        rows = [x for x in rows if (x["util_%"] or 0) >= args.min_util]
    if args.filter:
        rx = re.compile(args.filter, re.I)
        rows = [x for x in rows if any(rx.search(str(v)) for v in x.values())]

    def sk(x):
        n = _ipnet(x["network"])
        return (x["network_view"], n.version if n else 9,
                n or ipaddress.ip_network("0.0.0.0/0"))
    rows.sort(key=sk)
    r.add("networks", NET_COLS, rows, "Containers and networks")
    nv = [{"name": v.get("name", ""), "is_default": yes(v.get("is_default")),
           "dns_views": ", ".join(v.get("associated_dns_views") or []),
           "comment": v.get("comment", ""), "extattrs": ea_str(v.get("extattrs"))}
          for v in c.network_views()
          if not c.network_view or v.get("name") == c.network_view]
    r.add("network_views", ["name", "is_default", "dns_views", "comment", "extattrs"], nv,
          "Network views")
    r.summary = {"network_views": len(nv), "objects": len(rows),
                 "networks": sum(1 for x in rows if x["kind"].startswith("network")),
                 "containers": sum(1 for x in rows if x["kind"].startswith("container"))}
    return r


# ---------------- dhcp ----------------

def cmd_dhcp(c: Collector, args) -> Result:
    r = Result("dhcp")
    mrows = _member_rows(c)
    r.add("dhcp_members", ["host_name", "ipv4", "dhcp", "status", "alerts"],
          mrows, "Members and DHCP service")
    rngs = [_range_row(x) for x in c.ranges() + c.ranges(v6=True)]
    if args.min_util is not None:
        rngs = [x for x in rngs if (x["util_%"] or 0) >= args.min_util]
    r.add("ranges", RANGE_COLS, rngs, "DHCP ranges")
    fo = [{"name": f.get("name", ""),
           "primary": member_name(f.get("primary")) or f.get("primary", ""),
           "secondary": member_name(f.get("secondary")) or f.get("secondary", ""),
           "split": f.get("load_balance_split", ""),
           "mrd": f.get("max_response_delay", ""),
           "comment": f.get("comment", "")} for f in c.failovers()]
    r.add("failover", ["name", "primary", "secondary", "split", "mrd", "comment"], fo,
          "Failover associations")
    sn = [{"name": s.get("name", ""), "network_view": s.get("network_view", ""),
           "networks": ", ".join(n.get("_ref", "").split(":")[-1].split("/")[0]
                                 if isinstance(n, dict) else str(n)
                                 for n in s.get("networks", []) or []),
           "comment": s.get("comment", "")} for s in c.shared_networks()]
    r.add("shared_networks", ["name", "network_view", "networks", "comment"], sn,
          "Shared networks")
    dhcp_nets = [_net_row(n, "network") for n in c.networks() if n.get("members")]
    r.add("dhcp_networks", ["network", "network_view", "dhcp_util_%", "dhcp_members",
                            "comment"], dhcp_nets, "Networks with a DHCP server")
    fx = c.fixed_addresses()
    per_net = Counter((f.get("network_view", ""), f.get("network", "")) for f in fx)
    r.add("fixed_by_network", ["network_view", "network", "fixed_addresses"],
          [{"network_view": k[0], "network": k[1], "fixed_addresses": v}
           for k, v in sorted(per_net.items())], "Fixed addresses per network")
    if args.fixed:
        r.add("fixed_addresses", ["ipv4addr", "mac", "name", "network", "network_view",
                                  "disabled", "comment"],
              [{"ipv4addr": f.get("ipv4addr", ""), "mac": f.get("mac", ""),
                "name": f.get("name", ""), "network": f.get("network", ""),
                "network_view": f.get("network_view", ""),
                "disabled": yes(f.get("disable")),
                "comment": f.get("comment", "")} for f in fx], "Fixed addresses")
    if args.leases:
        leases = c.q("lease", c.netp(), fields=["address", "binding_state", "network",
                                                 "network_view", "client_hostname",
                                                 "hardware", "ends"],
                     limit=args.lease_limit)
        cnt = Counter((x.get("network_view", ""), x.get("network", ""),
                       x.get("binding_state", "")) for x in leases)
        r.add("lease_summary", ["network_view", "network", "binding_state", "leases"],
              [{"network_view": k[0], "network": k[1], "binding_state": k[2], "leases": v}
               for k, v in sorted(cnt.items())], "Lease summary")
        if len(leases) >= args.lease_limit:
            c.progress.clear()
            print(f"[warning] Reached the limit of {args.lease_limit} leases; "
                  "raise it with --lease-limit.", file=sys.stderr)
    r.summary = {"ranges": len(rngs), "failover": len(fo), "shared_networks": len(sn),
                 "dhcp_networks": len(dhcp_nets), "fixed_addresses": len(fx),
                 "members_dhcp_on": sum(1 for m in mrows if m["dhcp"] == "on")}
    return r


# ---------------- dns ----------------

ZONE_COLS = ["zone_type", "fqdn", "view", "format", "servers", "ns_group", "disabled",
             "comment"]


def _all_zones(c: Collector) -> list[dict]:
    out = []

    def srv(z):
        parts = []
        if z.get("grid_primary"):
            parts.append("P:" + members_str(z["grid_primary"]))
        if z.get("external_primaries"):
            parts.append("P(ext):" + members_str(z["external_primaries"]))
        if z.get("grid_secondaries"):
            parts.append("S:" + members_str(z["grid_secondaries"]))
        if z.get("external_secondaries"):
            parts.append("S(ext):" + members_str(z["external_secondaries"]))
        if not parts and z.get("ns_group"):
            parts.append(f"NS group: {z['ns_group']}")
        return "  ".join(parts)

    def row(ztype, z, fmt="", servers="", nsg=""):
        return {"zone_type": ztype, "fqdn": z.get("fqdn", ""), "view": z.get("view", ""),
                "format": fmt, "servers": servers, "ns_group": nsg,
                "disabled": yes(z.get("disable")), "comment": z.get("comment", ""),
                "_raw": z}

    for z in c.zones_auth():
        out.append(row("authoritative", z, z.get("zone_format", ""), srv(z),
                       z.get("ns_group", "") or ""))
    for z in c.zones_forward():
        fw = members_str(z.get("forward_to"))
        via = (f"  via {members_str(z.get('forwarding_servers'))}"
               if z.get("forwarding_servers") else "")
        out.append(row("forward", z, servers=f"→ {fw}{via}", nsg=z.get("ns_group", "") or ""))
    for z in c.zones_delegated():
        out.append(row("delegated", z, servers="→ " + members_str(z.get("delegate_to"))))
    for z in c.zones_stub():
        out.append(row("stub", z, servers="from " + members_str(z.get("stub_from"))))
    return out


def _strip_raw(rows):
    return [{k: v for k, v in r.items() if k != "_raw"} for r in rows]


def cmd_dns(c: Collector, args) -> Result:
    r = Result("dns")
    views = [{"name": v.get("name", ""), "network_view": v.get("network_view", ""),
              "is_default": yes(v.get("is_default")), "recursion": yes(v.get("recursion")),
              "disabled": yes(v.get("disable")),
              "match_clients": len(v.get("match_clients") or []),
              "comment": v.get("comment", "")} for v in c.dns_views()
             if not c.view or v.get("name") == c.view]
    r.add("dns_views", ["name", "network_view", "is_default", "recursion", "disabled",
                        "match_clients", "comment"], views, "DNS views")
    zones = _all_zones(c)
    if args.filter:
        rx = re.compile(args.filter, re.I)
        zones = [z for z in zones if rx.search(z["fqdn"])]
    if args.count_records:
        for z in zones:
            if z["zone_type"] == "authoritative":
                z["records"] = len(c.zone_records(z["fqdn"], z["view"]))
    cols = ZONE_COLS + (["records"] if args.count_records else [])
    r.add("zones", cols, _strip_raw(zones), "DNS zones")
    nsg = [{"name": n.get("name", ""),
            "primaries": members_str(n.get("grid_primary")) or
            members_str(n.get("external_primaries")),
            "secondaries": ", ".join(filter(None, [members_str(n.get("grid_secondaries")),
                                                   members_str(n.get("external_secondaries"))])),
            "comment": n.get("comment", "")} for n in c.ns_groups()]
    r.add("ns_groups", ["name", "primaries", "secondaries", "comment"], nsg, "NS groups")
    if args.zone:
        recs = c.zone_records(args.zone, args.view)
        r.add("records", ["name", "type", "address", "ttl", "view", "disabled", "comment"],
              [{"name": x.get("name", ""), "type": x.get("type", ""),
                "address": x.get("address", ""), "ttl": x.get("ttl", ""),
                "view": x.get("view", ""), "disabled": yes(x.get("disabled")),
                "comment": x.get("comment", "")} for x in recs],
              f"Records in {args.zone}")
    r.summary = {"views": len(views), "zones": len(zones),
                 **{f"zones_{k}": v for k, v in Counter(z["zone_type"] for z in zones).items()},
                 "ns_groups": len(nsg)}
    return r


# ---------------- search ----------------

# Section (DNS / IPAM / DHCP) each WAPI object belongs to
OBJ_SECTION = {
    "ipv4address": "IPAM", "ipv6address": "IPAM", "network": "IPAM", "ipv6network": "IPAM",
    "networkcontainer": "IPAM", "ipv6networkcontainer": "IPAM", "networkview": "IPAM",
    "fixedaddress": "DHCP", "ipv6fixedaddress": "DHCP", "lease": "DHCP", "range": "DHCP",
    "ipv6range": "DHCP", "macfilteraddress": "DHCP", "sharednetwork": "DHCP",
    "reservation": "DHCP", "dhcpfailover": "DHCP",
}


def section_of(objtype: str) -> str:
    if objtype in OBJ_SECTION:
        return OBJ_SECTION[objtype]
    if objtype.startswith(("record:", "zone_", "view", "nsgroup", "allrecords")):
        return "DNS"
    return "GRID"


@dataclass
class Hit:
    section: str     # DNS | IPAM | DHCP | GRID
    objtype: str
    name: str
    value: str
    view: str = ""
    details: dict = field(default_factory=dict)
    ref: str = ""
    query: str = ""
    via_global: bool = False


def _ips_of_host(obj: dict) -> list[str]:
    ips = [a.get("ipv4addr") for a in obj.get("ipv4addrs", []) if a.get("ipv4addr")]
    ips += [a.get("ipv6addr") for a in obj.get("ipv6addrs", []) if a.get("ipv6addr")]
    return ips


def normalize_mac(text: str) -> str | None:
    """Accepts aa:bb:cc:dd:ee:ff, AA-BB-CC-DD-EE-FF, aabb.ccdd.eeff (Cisco),
    aabbccddeeff and a:b:c:d:e:f. Returns 'aa:bb:cc:dd:ee:ff'."""
    t = text.strip().lower()
    if re.fullmatch(r"[0-9a-f]{1,2}([:-][0-9a-f]{1,2}){5}", t):
        return ":".join(x.zfill(2) for x in re.split(r"[:-]", t))
    if re.fullmatch(r"[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}", t) or \
            re.fullmatch(r"[0-9a-f]{12}", t):
        h = t.replace(".", "")
        return ":".join(h[i:i + 2] for i in range(0, 12, 2))
    return None


def mac_prefix_regex(text: str) -> str | None:
    """Partial MAC of 3-5 octets with ':' or '-' (e.g. an OUI) -> regex '^00:50:56'."""
    t = text.strip().lower()
    if re.fullmatch(r"[0-9a-f]{2}([:-][0-9a-f]{2}){2,4}[:-]?", t):
        return "^" + t.replace("-", ":").rstrip(":")
    return None


def classify(q: str, regex: bool = False) -> str:
    if not regex and normalize_mac(q):
        return "mac"
    if not regex and mac_prefix_regex(q):
        return "mac_prefix"
    try:
        ipaddress.ip_address(q)
        return "ip"
    except ValueError:
        return "fqdn" if "." in q and not regex else "text"


SKIP_HOSTFILE = {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback",
                 "broadcasthost", "ip6-allnodes", "ip6-allrouters", "ip6-localnet",
                 "ip6-mcastprefix"}


# Characters with a meaning in a POSIX/PCRE regex. Python's re.escape() also
# escapes '-', ' ', '#', '&', '~'..., and an escaped ordinary character such
# as '\-' is undefined in POSIX regex: NIOS may not read it as a literal '-',
# so names like 'srv-web01' could silently match nothing.
_RX_META = set(".^$*+?()[]{}|\\")


def wapi_escape(text: str) -> str:
    """Escape a literal for a WAPI '~' search, touching only real metacharacters."""
    return "".join(f"\\{ch}" if ch in _RX_META else ch for ch in text)


def ci_regex(pattern: str) -> str:
    """Make a regex case-insensitive without flags: letters -> [aA]. Letters
    after a backslash or inside [...] are left alone."""
    out, i, in_class = [], 0, False
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\" and i + 1 < len(pattern):
            out.append(pattern[i:i + 2])
            i += 2
            continue
        if ch == "[":
            in_class = True
        elif ch == "]":
            in_class = False
        if ch.isalpha() and not in_class and ch.lower() != ch.upper():
            out.append(f"[{ch.lower()}{ch.upper()}]")
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def read_hostfile(path: str) -> list[str]:
    """One entry per line (FQDN, IP, MAC or text); '#' starts a comment. Lines with
    several tokens (e.g. /etc/hosts: '10.0.0.5 web01 web01.example.com') add each
    token. Loopback/multicast addresses and localhost names are skipped."""
    if path == "-":
        lines = sys.stdin.read().splitlines()
    else:
        with open(path, encoding="utf-8-sig") as fh:
            lines = fh.read().splitlines()
    entries: list[str] = []
    for line in lines:
        line = line.split("#", 1)[0].strip()
        for tok in re.split(r"[\s,;]+", line):
            if not tok or tok.lower() in SKIP_HOSTFILE:
                continue
            try:
                ip = ipaddress.ip_address(tok)
                if ip.is_loopback or ip.is_multicast or ip.is_unspecified:
                    continue
            except ValueError:
                pass
            entries.append(tok)
    return list(dict.fromkeys(entries))


class Searcher:
    def __init__(self, c: Collector, types: set[str] | None = None):
        self.c = c
        self.types = types                # None = every section
        self.hits: list[Hit] = []
        self._seen: set[str] = set()
        self.query = ""
        self.query_norm = ""
        self.fallback = True
        self.fallbacks: list[str] = []

    def _allowed(self, objtype: str) -> bool:
        return self.types is None or objtype == "search" or \
            section_of(objtype).lower() in self.types

    def _q(self, objtype, params, fields=None):
        if not self._allowed(objtype):
            return []
        return self.c.q(objtype, params, fields)   # uses --limit (default 100000)

    def _add(self, h: Hit):
        if self.types is not None and h.section.lower() not in self.types:
            return
        h.query = self.query
        # Same object = same _ref. The name/value signature is only used for
        # objects without _ref: two distinct objects can share name, value and
        # view (e.g. one name in two zones) and both must be listed.
        key = (f"{self.query}|{h.ref}" if h.ref else
               f"{self.query}|{h.objtype}|{h.name}|{h.value}|{h.view}")
        if key in self._seen:
            return
        self._seen.add(key)
        self.hits.append(h)

    def _hit(self, objtype, o, name, value, view=None):
        self._add(Hit(section_of(objtype), objtype, name, value,
                      o.get("view", "") if view is None else view, _clean(o),
                      o.get("_ref", "")))

    def _dns(self, objtype, o, value):
        self._hit(objtype, o, o.get("name", ""), value)

    def _lease_hit(self, o):
        self._hit("lease", o, o.get("client_hostname", ""),
                  f"{o.get('address', '')} mac={o.get('hardware', '')} "
                  f"{o.get('binding_state', '')}".strip(), o.get("network_view", ""))

    def _fixed_hit(self, o):
        self._hit("fixedaddress", o, o.get("name", ""),
                  f"{o.get('ipv4addr', '')} mac={o.get('mac', '')}", o.get("network_view", ""))

    def _ipam_hit(self, o, objtype):
        types = ",".join(o.get("types", []))
        value = f"{o.get('status', '')} [{types}]" if types else o.get("status", "")
        if o.get("is_conflict"):
            value += " CONFLICT"
        self._hit(objtype, o, ", ".join(o.get("names", [])) or o.get("ip_address", ""),
                  f"{o.get('ip_address', '')} {value}".strip(), o.get("network_view", ""))

    # ---- by name ----
    def by_fqdn(self, fqdn: str) -> set[str]:
        fqdn = fqdn.rstrip(".").lower()
        d = self.c.dnsp
        ips: set[str] = set()
        for o in self._q("record:a", d({"name": fqdn})):
            ips.add(o.get("ipv4addr", ""))
            self._dns("record:a", o, o.get("ipv4addr", ""))
        for o in self._q("record:aaaa", d({"name": fqdn})):
            ips.add(o.get("ipv6addr", ""))
            self._dns("record:aaaa", o, o.get("ipv6addr", ""))
        for o in self._q("record:host", d({"name": fqdn}),
                         ["aliases", "configure_for_dns", "comment"]):
            hips = _ips_of_host(o)
            ips.update(hips)
            self._dns("record:host", o, ", ".join(hips))
        for key in ("name", "canonical"):
            for o in self._q("record:cname", d({key: fqdn})):
                self._dns("record:cname", o, f"-> {o.get('canonical', '')}")
        for o in self._q("record:ptr", d({"ptrdname": fqdn})):
            ip = o.get("ipv4addr") or o.get("ipv6addr") or ""
            self._dns("record:ptr", o, f"{ip} -> {o.get('ptrdname', '')}")
        for key in ("name", "mail_exchanger"):
            for o in self._q("record:mx", d({key: fqdn})):
                self._dns("record:mx", o, f"{o.get('preference')} {o.get('mail_exchanger')}")
        for o in self._q("record:txt", d({"name": fqdn})):
            self._dns("record:txt", o, o.get("text", ""))
        for o in self._q("record:srv", d({"target": fqdn})):
            self._dns("record:srv", o, f"{o.get('target')}:{o.get('port')}")
        for o in self._q("zone_auth", d({"fqdn": fqdn})):
            self._hit("zone_auth", o, o.get("fqdn", ""), "authoritative zone")
        short = re.escape(fqdn.split(".")[0])
        for o in self._q("lease", self.c.netp({"client_hostname~": f"^{short}"}),
                         ["client_hostname", "hardware", "binding_state", "starts", "ends"]):
            self._lease_hit(o)
        ips.discard("")
        return ips

    # ---- by IP ----
    def by_ip(self, ip: str):
        d, n = self.c.dnsp, self.c.netp
        if ipaddress.ip_address(ip).version == 4:
            for o in self._q("ipv4address", n({"ip_address": ip}),
                             ["names", "status", "types", "usage", "mac_address",
                              "lease_state", "network", "is_conflict", "conflict_types",
                              "extattrs"]):
                self._ipam_hit(o, "ipv4address")
            for o in self._q("record:a", d({"ipv4addr": ip})):
                self._dns("record:a", o, o.get("ipv4addr", ""))
            for o in self._q("record:host", d({"ipv4addr": ip})):
                self._dns("record:host", o, ", ".join(_ips_of_host(o)))
            for o in self._q("record:ptr", d({"ipv4addr": ip})):
                self._dns("record:ptr", o, f"{ip} -> {o.get('ptrdname', '')}")
            for o in self._q("fixedaddress", n({"ipv4addr": ip}), ["name", "comment"]):
                self._fixed_hit(o)
            for o in self._q("lease", n({"address": ip}),
                             ["client_hostname", "hardware", "binding_state", "starts", "ends"]):
                self._lease_hit(o)
            for o in self._q("network", n({"contains_address": ip}), ["comment", "extattrs"]):
                self._hit("network", o, o.get("network", ""), o.get("comment", ""),
                          o.get("network_view", ""))
        else:
            for o in self._q("ipv6address", n({"ip_address": ip}),
                             ["names", "status", "types", "usage", "duid", "network",
                              "is_conflict"]):
                self._ipam_hit(o, "ipv6address")
            for o in self._q("record:aaaa", d({"ipv6addr": ip})):
                self._dns("record:aaaa", o, o.get("ipv6addr", ""))
            for o in self._q("record:host", d({"ipv6addr": ip})):
                self._dns("record:host", o, ", ".join(_ips_of_host(o)))
            for o in self._q("record:ptr", d({"ipv6addr": ip})):
                self._dns("record:ptr", o, f"{ip} -> {o.get('ptrdname', '')}")
            for o in self._q("ipv6network", n({"contains_address": ip}), ["comment"]):
                self._hit("ipv6network", o, o.get("network", ""), o.get("comment", ""),
                          o.get("network_view", ""))

    # ---- by MAC ----
    def by_mac(self, mac: str) -> set[str]:
        n, ips = self.c.netp, set()
        for o in self._q("fixedaddress", n({"mac": mac}), ["name", "comment", "disable"]):
            ips.add(o.get("ipv4addr", ""))
            self._fixed_hit(o)
        for o in self._q("lease", n({"hardware": mac}),
                         ["client_hostname", "hardware", "binding_state", "starts", "ends"]):
            ips.add(o.get("address", ""))
            self._lease_hit(o)
        for o in self._q("ipv4address", n({"mac_address": mac}),
                         ["names", "status", "types", "usage", "mac_address", "network",
                          "is_conflict", "conflict_types", "lease_state"]):
            ips.add(o.get("ip_address", ""))
            self._ipam_hit(o, "ipv4address")
        for o in self._q("record:host", self.c.dnsp({"mac": mac}), ["comment"]):
            hips = [a.get("ipv4addr") for a in o.get("ipv4addrs", [])
                    if (a.get("mac") or "").lower() == mac] or _ips_of_host(o)
            ips.update(hips)
            self._dns("record:host", o, ", ".join(hips) + f" mac={mac}")
        for o in self._q("macfilteraddress", {"mac": mac},
                         ["filter", "username", "comment", "never_expires", "expiration_time"]):
            self._hit("macfilteraddress", o, o.get("filter", ""),
                      f"mac={o.get('mac', '')} {o.get('username', '')}".strip(), "")
        ips.discard("")
        return ips

    def by_mac_prefix(self, rx: str):
        n = self.c.netp
        for o in self._q("fixedaddress", n({"mac~": rx}), ["name", "comment"]):
            self._fixed_hit(o)
        for o in self._q("lease", n({"hardware~": rx}),
                         ["client_hostname", "hardware", "binding_state", "starts", "ends"]):
            self._lease_hit(o)
        for o in self._q("macfilteraddress", {"mac~": rx}, ["filter", "username", "comment"]):
            self._hit("macfilteraddress", o, o.get("filter", ""),
                      f"mac={o.get('mac', '')} {o.get('username', '')}".strip(), "")

    # ---- WAPI global search ----
    def _search_text(self, pattern: str) -> list[dict]:
        """search_string regex, case-insensitive like the GUI. Plain '~' is
        case-sensitive in WAPI, so 'Web01' would miss 'web01'. '~:' (regex +
        case-insensitive) is tried first; if the Grid refuses it, the pattern
        itself is made case-insensitive ([wW][eE][bB]01)."""
        if not self._allowed("search"):
            return []
        c = self.c
        if c.w.search_ci_ok is not False:
            c.progress.tick("search")
            try:
                out = c.w.get("search", {"search_string~:": pattern}, None, c.limit)
                c.w.search_ci_ok = True
                return out
            except WapiError as e:
                if e.status == 401:
                    raise
                if e.status != 400 or c.w.search_ci_ok:
                    c.errors.append(f"search: {e}")   # bad regex, timeout...
                    c._log_warn(f"search: {e}")
                    return []
                c._log_warn(f"search_string~: refused ({e}); using [aA] classes")
                c.w.search_ci_ok = False
            except requests.RequestException as e:
                if isinstance(e, requests.exceptions.SSLError):
                    raise
                c.errors.append(f"search: {e}")
                return []
        return self._q("search", {"search_string~": ci_regex(pattern)})

    def global_search(self, text: str, regex: bool = False, kind: str = "text"):
        """Like the Grid Manager search bar: 'contains' match, case-insensitive.
        WAPI 'search_string=' is an exact match, so a regex is used instead.
        For an IP or a MAC the dedicated 'address=' / 'mac_address=' searches
        are added: they find objects that only hold the address in a
        structured field (host addresses, leases, fixed addresses...)."""
        pattern = text if regex else wapi_escape(text)
        objs = list(self._search_text(pattern))
        if kind == "ip":
            objs += self._q("search", {"address": text})
        elif kind == "mac":
            objs += self._q("search", {"mac_address": text})
        for o in objs:
            ref = o.get("_ref", "")
            ot = objtype_from_ref(ref)
            name = _first(o, "name", "fqdn", "client_hostname", default="")
            if not name and o.get("names"):
                name = ", ".join(map(str, o["names"]))
            name = name or _first(o, "ip_address", "address", "ipv4addr", "ipv6addr",
                                  "network", default=ref.split(":", 1)[-1])
            value = _first(o, "ipv4addr", "ipv6addr", "canonical", "ptrdname",
                           "address", "mac", "comment")
            if isinstance(value, list):
                value = ", ".join(map(str, value))
            if ot == "record:host":
                value = ", ".join(_ips_of_host(o))
            self._add(Hit(section_of(ot), ot, str(name), str(value),
                          _first(o, "view", "network_view"), _clean(o), ref,
                          via_global=True))

    def run(self, query: str, use_global: bool, regex: bool,
            follow_ips: bool = True) -> str:
        q = query.strip()
        self.query = q
        self.query_norm = ""
        kind = classify(q, regex)
        if kind == "mac":
            self.query_norm = normalize_mac(q)
            ips = self.by_mac(self.query_norm)
            if follow_ips:
                for ip in sorted(ips):
                    self.by_ip(ip)
        elif kind == "mac_prefix":
            self.by_mac_prefix(mac_prefix_regex(q))
        elif kind == "ip":
            self.by_ip(q)
        elif kind == "fqdn":
            for ip in sorted(self.by_fqdn(q)):
                self.by_ip(ip)
        if use_global or kind == "text":
            self.global_search(self.query_norm or q, regex=regex, kind=kind)
        elif self.fallback and not any(h.query == q for h in self.hits):
            # Nothing found with the specific lookups: ask WAPI Global Search, which
            # covers every object type and matches partially, as the GUI does.
            self.fallbacks.append(q)
            self.global_search(self.query_norm or q, regex=regex, kind=kind)
        return kind


# Names as the Grid Manager Global Search shows them
GUI_TYPES = {
    "record:a": "A Record", "record:aaaa": "AAAA Record", "record:host": "Host Record",
    "record:cname": "CNAME Record", "record:ptr": "PTR Record", "record:mx": "MX Record",
    "record:txt": "TXT Record", "record:srv": "SRV Record", "record:ns": "NS Record",
    "record:dname": "DNAME Record", "record:naptr": "NAPTR Record",
    "record:host_ipv4addr": "Host Record (IPv4)", "record:host_ipv6addr": "Host Record (IPv6)",
    "zone_auth": "Authoritative Zone", "zone_forward": "Forward Zone",
    "zone_delegated": "Delegated Zone", "zone_stub": "Stub Zone",
    "fixedaddress": "Fixed Address", "ipv6fixedaddress": "IPv6 Fixed Address",
    "lease": "DHCP Lease", "range": "DHCP Range", "ipv6range": "IPv6 DHCP Range",
    "network": "IPv4 Network", "ipv6network": "IPv6 Network",
    "networkcontainer": "IPv4 Network Container",
    "ipv6networkcontainer": "IPv6 Network Container",
    "ipv4address": "IPv4 Address", "ipv6address": "IPv6 Address",
    "macfilteraddress": "MAC Filter Address", "sharednetwork": "Shared Network",
    "reservation": "Reservation", "member": "Grid Member", "view": "DNS View",
    "networkview": "Network View",
}

GUI_FIELDS = {
    "name": "Name", "fqdn": "FQDN", "ipv4addr": "IPv4 Address", "ipv6addr": "IPv6 Address",
    "ip_address": "IP Address", "address": "IP Address", "network": "Network",
    "mac": "MAC Address", "mac_address": "MAC Address", "hardware": "MAC Address",
    "duid": "DUID", "comment": "Comment", "canonical": "Canonical Name",
    "ptrdname": "Domain Name", "mail_exchanger": "Mail Exchanger", "text": "Text",
    "target": "Target", "aliases": "Aliases", "names": "Names",
    "client_hostname": "Client Hostname", "username": "Username", "filter": "MAC Filter",
    "start_addr": "Start Address", "end_addr": "End Address", "dns_name": "DNS Name",
    "host_name": "Host Name", "uid": "UID",
}

MATCH_PRIORITY = ["name", "fqdn", "ipv4addr", "ipv6addr", "ip_address", "address", "mac",
                  "mac_address", "hardware", "network", "canonical", "ptrdname",
                  "client_hostname", "aliases", "names", "mail_exchanger", "target",
                  "text", "comment"]

DATE_FIELDS = ["ends", "starts", "expiration_time", "tstp", "cltt", "last_queried"]


def _flatten(obj, path=""):
    """Yield (path, value) for every scalar leaf of a WAPI object."""
    if isinstance(obj, dict):
        if "value" in obj and set(obj) <= {"value", "inheritance_source",
                                           "descendants_action"}:
            yield path, obj["value"]
            return
        for k, v in obj.items():
            if k.startswith("_"):
                continue
            yield from _flatten(v, f"{path}.{k}" if path else k)
    elif isinstance(obj, list):
        for v in obj:
            yield from _flatten(v, path)
    elif obj not in (None, ""):
        yield path, obj


def _field_label(path: str) -> str:
    parts = path.split(".")
    if parts[0] == "extattrs" and len(parts) > 1:
        return f"Extensible Attribute ({parts[1]})"
    leaf = parts[-1]
    return GUI_FIELDS.get(leaf, leaf.replace("_", " ").title())


def match_property(details: dict, query: str, kind: str, regex: bool,
                   mac: str = "") -> tuple[str, str]:
    """Which field of the object matched the query, and its value."""
    q = query.strip().lower().rstrip(".")
    rx = None
    if regex:
        try:
            rx = re.compile(query, re.I)
        except re.error:
            rx = None
    exact, partial = [], []
    for path, val in _flatten(details):
        sv = str(val)
        lv = sv.lower().rstrip(".")
        leaf = path.split(".")[-1]
        is_mac_field = leaf in ("mac", "mac_address", "hardware")
        if mac and is_mac_field:
            ok_exact, ok_part = normalize_mac(sv) == mac, False
        elif kind == "mac_prefix" and is_mac_field:
            ok_exact, ok_part = False, lv.startswith(q.replace("-", ":"))
        elif rx is not None:
            ok_exact, ok_part = False, bool(rx.search(sv))
        else:
            ok_exact = lv == q
            ok_part = (not ok_exact) and q in lv
            if kind == "fqdn" and not ok_exact and leaf == "client_hostname":
                ok_part = lv.startswith(q.split(".")[0])
        if ok_exact:
            exact.append((path, sv))
        elif ok_part:
            partial.append((path, sv))

    def rank(item):
        leaf = item[0].split(".")[-1]
        return MATCH_PRIORITY.index(leaf) if leaf in MATCH_PRIORITY else 99

    for lst in (exact, partial):
        if lst:
            path, sv = sorted(lst, key=rank)[0]
            return _field_label(path), sv
    return "", ""


def _fmt_date(v) -> str:
    try:
        return datetime.fromtimestamp(int(v)).strftime("%Y-%m-%d %H:%M")
    except (TypeError, ValueError, OverflowError, OSError):
        return str(v)


def ip_or_date(h: Hit) -> str:
    d = h.details
    ip = _first(d, "ipv4addr", "ipv6addr", "ip_address", "address")
    if not ip and h.objtype == "record:host":
        ip = ", ".join(_ips_of_host(d))
    if not ip and h.objtype in ("range", "ipv6range") and d.get("start_addr"):
        ip = f"{d.get('start_addr')} - {d.get('end_addr', '')}"
    for f in DATE_FIELDS:
        if d.get(f) not in (None, ""):
            date = _fmt_date(d[f])
            return f"{ip} ({date})" if ip else date
    return str(ip or "")


SEARCH_COLS_GUI = ["type", "query", "name", "object", "matched_property", "matched_value",
                   "ip_address_date", "comment", "view"]
SEARCH_COLS_CLASSIC = ["type", "query", "object_type", "name", "value", "view"]
SEARCH_HEADERS = {"type": "Type", "query": "Query", "name": "Name", "object": "Object",
                  "matched_property": "Matched property", "matched_value": "Matched Value",
                  "ip_address_date": "IP Address / Date", "comment": "Comment",
                  "view": "View", "object_type": "Object type", "value": "Value",
                  "kind": "Detected as", "results": "Results"}
SECTION_ORDER = {"DNS": 0, "IPAM": 1, "DHCP": 2, "GRID": 3}


def search_entries(args) -> list[str]:
    entries = list(getattr(args, "query", None) or [])
    if getattr(args, "hostfile", None):
        try:
            entries += read_hostfile(args.hostfile)
        except OSError as e:
            sys.exit(f"Cannot read hostfile: {e}")
    entries = list(dict.fromkeys(e.strip() for e in entries if e.strip()))
    if not entries:
        sys.exit("Nothing to search: give one or more entries or -hf/--hostfile FILE")
    return entries


def cmd_search(c: Collector, args) -> Result:
    types = parse_types(args.type, SECTIONS)
    entries = search_entries(args)
    s = Searcher(c, types)
    s.fallback = not args.no_fallback
    kinds, norms = {}, {}
    c.progress.begin(len(entries), "Searching")
    for q in entries:
        c.progress.step(q)
        kinds[q] = s.run(q, args.use_global, args.regex, follow_ips=not args.no_follow)
        if kinds[q] == "mac":
            norms[q] = s.query_norm
        c.progress.advance()
    c.progress.clear()
    order = {q: i for i, q in enumerate(entries)}
    hits = sorted(s.hits, key=lambda h: (order.get(h.query, 0),
                                         SECTION_ORDER.get(h.section, 9), h.objtype, h.name))
    rows, full = [], []
    for h in hits:
        prop, val = match_property(h.details, h.query, kinds[h.query], args.regex,
                                   norms.get(h.query, ""))
        if not prop:
            prop, val = (("Contains the IP", h.name) if h.objtype in ("network", "ipv6network")
                         else ("Related", h.value))
        row = {"type": h.section, "query": h.query, "name": h.name,
               "object": GUI_TYPES.get(h.objtype, h.objtype), "object_type": h.objtype,
               "matched_property": prop, "matched_value": val,
               "ip_address_date": ip_or_date(h), "comment": h.details.get("comment", ""),
               "view": h.view, "value": h.value}
        rows.append(row)
        d = asdict(h)
        d.update({k: row[k] for k in ("object", "matched_property", "matched_value",
                                      "ip_address_date", "comment")})
        full.append(d)
    cols = SEARCH_COLS_CLASSIC if args.layout == "classic" else SEARCH_COLS_GUI
    if len(entries) == 1:
        cols = [x for x in cols if x != "query"]
    r = Result("search")
    title = (f"Results for {entries[0]}" if len(entries) == 1
             else f"Results for {len(entries)} entries")
    r.add("results", cols, rows, title, SEARCH_HEADERS)
    if len(entries) > 1:
        per = Counter(h.query for h in hits)
        r.add("entries", ["query", "kind", "results"],
              [{"query": q, "kind": kinds[q], "results": per.get(q, 0)} for q in entries],
              "Entries searched", SEARCH_HEADERS)
    r.summary = {"entries": len(entries), "total": len(hits),
                 **({"type_filter": ",".join(sorted(types))} if types else {}),
                 **({"query_type": kinds[entries[0]]} if len(entries) == 1 else {}),
                 **({"normalized_mac": norms[entries[0]]}
                    if len(entries) == 1 and entries[0] in norms else {}),
                 **dict(Counter(h.section for h in hits))}
    if s.fallbacks:
        r.summary["global_fallback"] = len(s.fallbacks)
    if c.w.truncated:
        r.summary["truncated"] = dict(c.w.truncated)
        print(f"[warning] Results cut at --limit for: "
              f"{', '.join(f'{k} ({v})' for k, v in c.w.truncated.items())}. "
              f"Raise --limit to see everything.", file=sys.stderr)
    r.summary["_hits"] = full
    return r


# ---------------- audit ----------------

def run_checks(c: Collector, warn: float, crit: float, deep: bool = False,
               deep_max: int = 200, areas: set[str] | None = None) -> list[Finding]:
    F: list[Finding] = []

    def want(area):
        return areas is None or area in areas

    if want("grid"):
        for m in c.members():
            hn = m.get("host_name", "")
            node, bad = _node_status(m)
            if any(s in node for s in ("FAILED", "OFFLINE")):
                F.append(Finding("CRIT", "GRID", "Member down", hn, f"NODE_STATUS={node}"))
            elif "WARNING" in node:
                F.append(Finding("WARN", "GRID", "Member with warnings", hn,
                                 f"NODE_STATUS={node}"))
            for b in bad:
                sev = "CRIT" if "FAILED" in b or "OFFLINE" in b else "WARN"
                F.append(Finding(sev, "GRID", "Service problem", hn, b))

    if want("ipam"):
        for n in c.networks():
            u = util_pct(n.get("utilization"))
            net, nv = n.get("network", ""), n.get("network_view", "")
            if u is not None and u >= crit:
                F.append(Finding("CRIT", "IPAM", "Network almost full", net,
                                 f"utilization {u}%", nv))
            elif u is not None and u >= warn:
                F.append(Finding("WARN", "IPAM", "High network utilization", net,
                                 f"utilization {u}%", nv))
            elif u == 0 and not n.get("disable"):
                F.append(Finding("INFO", "IPAM", "Unused network (0%)", net,
                                 "possibly orphaned; confirm with discovery", nv))
            if n.get("disable"):
                F.append(Finding("INFO", "IPAM", "Disabled network", net,
                                 n.get("comment", ""), nv))
            if not n.get("comment") and not n.get("extattrs"):
                F.append(Finding("INFO", "IPAM", "Network without comment or EA", net,
                                 "hard to tell owner/site", nv))
        for n in c.containers():
            u = util_pct(n.get("utilization"))
            if u is not None and u >= crit:
                F.append(Finding("WARN", "IPAM", "Container almost full", n.get("network", ""),
                                 f"utilization {u}%", n.get("network_view", "")))

    if want("dhcp"):
        fo_names = {f.get("name") for f in c.failovers()}
        for rg in c.ranges():
            rr = _range_row(rg)
            u = rr["util_%"]
            if u is not None and u >= crit:
                F.append(Finding("CRIT", "DHCP", "DHCP range almost exhausted", rr["range"],
                                 f"utilization {u}%", rr["network_view"]))
            elif u is not None and u >= warn:
                F.append(Finding("WARN", "DHCP", "High DHCP range utilization", rr["range"],
                                 f"utilization {u}%", rr["network_view"]))
            srv = rg.get("server_association_type", "")
            if not rg.get("disable") and srv in ("NONE", "") and not rg.get("member") \
                    and not rg.get("failover_association") and not rg.get("ms_server"):
                F.append(Finding("WARN", "DHCP", "Range without DHCP server", rr["range"],
                                 "no member serves it", rr["network_view"]))
            if srv == "FAILOVER" and fo_names and rg.get("failover_association") not in fo_names:
                F.append(Finding("WARN", "DHCP", "Missing failover association", rr["range"],
                                 f"association {rg.get('failover_association')}",
                                 rr["network_view"]))
            if rg.get("disable"):
                F.append(Finding("INFO", "DHCP", "Disabled range", rr["range"], rr["comment"],
                                 rr["network_view"]))
        nets_with_ranges = {rg.get("network") for rg in c.ranges()}
        for n in c.networks():
            if n.get("members") and n.get("network") not in nets_with_ranges:
                F.append(Finding("INFO", "DHCP", "DHCP network without ranges",
                                 n.get("network", ""),
                                 "has a DHCP member but no range (fixed only?)",
                                 n.get("network_view", "")))
        macs = defaultdict(list)
        for f in c.fixed_addresses():
            mac = (f.get("mac") or "").lower()
            if mac and mac != "00:00:00:00:00:00" and \
                    f.get("match_client", "MAC_ADDRESS") == "MAC_ADDRESS":
                macs[(f.get("network_view", ""), mac)].append(f.get("ipv4addr", ""))
        for (nv, mac), ips in macs.items():
            if len(ips) > 1:
                F.append(Finding("WARN", "DHCP", "Duplicate MAC in fixed addresses", mac,
                                 ", ".join(ips), nv))

    if want("dns"):
        zones = _all_zones(c)
        for z in zones:
            raw = z["_raw"]
            auth = z["zone_type"] == "authoritative"
            if z["disabled"]:
                F.append(Finding("INFO", "DNS", "Disabled zone", z["fqdn"], z["zone_type"],
                                 z["view"]))
            if auth and not z["servers"] and not z["disabled"]:
                F.append(Finding("WARN", "DNS", "Zone without assigned servers", z["fqdn"],
                                 "no primary and no NS group: not served", z["view"]))
            if auth and raw.get("grid_primary") and not raw.get("grid_secondaries") \
                    and not raw.get("external_secondaries") and not z["ns_group"]:
                F.append(Finding("INFO", "DNS", "Zone without secondaries", z["fqdn"],
                                 "single authoritative server", z["view"]))
            if auth and raw.get("locked"):
                F.append(Finding("INFO", "DNS", "Locked zone", z["fqdn"], "locked=true",
                                 z["view"]))
            if z["zone_type"] == "forward" and not raw.get("forward_to"):
                F.append(Finding("WARN", "DNS", "Forward zone without forwarders", z["fqdn"],
                                 "", z["view"]))
        zv = Counter(z["view"] for z in zones)
        for v in c.dns_views():
            if not zv.get(v.get("name")) and not c.view:
                F.append(Finding("INFO", "DNS", "DNS view without zones", v.get("name", ""), ""))

    if deep and want("ipam"):
        for n in [n for n in c.networks() if not n.get("disable")][:deep_max]:
            for a in c.q("ipv4address", {"network": n.get("network"),
                                         "network_view": n.get("network_view", "default"),
                                         "is_conflict": "true"},
                         ["names", "conflict_types", "mac_address"], optional=True):
                F.append(Finding("WARN", "IPAM", "IP conflict", a.get("ip_address", ""),
                                 ",".join(a.get("conflict_types", [])) + " " +
                                 ", ".join(a.get("names", [])), n.get("network_view", "")))
    sev_order = {"CRIT": 0, "WARN": 1, "INFO": 2}
    F.sort(key=lambda f: (sev_order.get(f.severity, 9), f.type, f.check, f.object))
    return F


FINDING_COLS = ["type", "severity", "check", "object", "view", "detail"]


def cmd_audit(c: Collector, args) -> Result:
    r = Result("audit")
    areas = parse_types(args.type, AUDIT_AREAS)
    r.findings = run_checks(c, args.warn, args.crit, args.deep, args.deep_max, areas)
    if args.min_severity:
        keep = {"CRIT": {"CRIT"}, "WARN": {"CRIT", "WARN"},
                "INFO": {"CRIT", "WARN", "INFO"}}[args.min_severity]
        r.findings = [f for f in r.findings if f.severity in keep]
    r.add("findings", FINDING_COLS, [asdict(f) for f in r.findings], "Findings")
    cnt = Counter(f.severity for f in r.findings)
    r.summary = {"CRIT": cnt.get("CRIT", 0), "WARN": cnt.get("WARN", 0),
                 "INFO": cnt.get("INFO", 0)}
    byc = Counter((f.type, f.severity, f.check) for f in r.findings)
    r.add("findings_summary", ["type", "severity", "check", "total"],
          [{"type": k[0], "severity": k[1], "check": k[2], "total": v} for k, v in
           sorted(byc.items(), key=lambda x: ({"CRIT": 0, "WARN": 1, "INFO": 2}[x[0][1]],
                                              -x[1]))], "Findings by check")
    return r


# ---------------- report ----------------

def cmd_report(c: Collector, args) -> Result:
    ns = argparse.Namespace(depth=0, no_ranges=False, max_zones=0, no_containers=False,
                            min_util=None, filter=None, fixed=True, leases=args.leases,
                            lease_limit=args.lease_limit, count_records=False,
                            zone=None, view=args.view, warn=args.warn, crit=args.crit,
                            deep=args.deep, deep_max=args.deep_max, min_severity=None,
                            type=args.type)
    parts = {"info": cmd_info(c, ns), "structure": cmd_structure(c, ns),
             "ipam": cmd_ipam(c, ns), "dhcp": cmd_dhcp(c, ns), "dns": cmd_dns(c, ns),
             "audit": cmd_audit(c, ns)}
    r = Result("report")
    r.tree = parts["structure"].tree
    r.findings = parts["audit"].findings
    seen = set()
    for p in ("info", "ipam", "dhcp", "dns", "audit"):
        for s in parts[p].sections:
            if s.name not in seen:
                seen.add(s.name)
                r.sections.append(s)
    r.summary = {"structure": parts["structure"].summary, "findings": parts["audit"].summary,
                 "wapi_version": c.w.version, "grid": parts["info"].summary.get("grid")}
    os.makedirs(args.out, exist_ok=True)
    c.elapsed = time.monotonic() - c.progress.start
    meta = make_meta(c, "report")
    with open(os.path.join(args.out, "infoblox_audit.json"), "w", encoding="utf-8") as f:
        json.dump(result_to_json(r, meta), f, indent=2, ensure_ascii=False, default=str)
    with open(os.path.join(args.out, "structure.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(r.tree) + "\n")
    write_csvs(r, args.out)
    with open(os.path.join(args.out, "report.html"), "w", encoding="utf-8") as f:
        f.write(render_html(r, meta))
    c.progress.clear()
    print(f"Report written to {os.path.abspath(args.out)}/ "
          "(report.html, infoblox_audit.json, structure.txt, *.csv)", file=sys.stderr)
    return r


# ==========================================================================
# Output: table, JSON, CSV, HTML
# ==========================================================================

def _cell(v) -> str:
    if v is None:
        return ""
    if isinstance(v, bool):
        return "yes" if v else "no"
    if isinstance(v, (list, dict)):
        return json.dumps(v, ensure_ascii=False)
    return str(v)


HEADER_WORDS = {"ipv4": "IPv4", "ipv6": "IPv6", "dhcp": "DHCP", "dns": "DNS", "ha": "HA",
                "nios": "NIOS", "mac": "MAC", "ttl": "TTL", "ns": "NS", "mrd": "MRD",
                "fqdn": "FQDN", "ipv4addr": "IPv4 Address", "extattrs": "EA"}


def header_of(sec: Section, col: str) -> str:
    if col in sec.headers:
        return sec.headers[col]
    words = col.replace("_%", " %").split("_")
    return " ".join(HEADER_WORDS.get(w, w.capitalize()) for w in words)


def _simple_grid(headers: list[str], rows: list[list[str]]) -> str:
    """psql-like table used when tabulate is not installed."""
    w = [max([len(h)] + [len(r[i]) for r in rows]) for i, h in enumerate(headers)]
    border = "+" + "+".join("-" * (x + 2) for x in w) + "+"
    middle = "|" + "+".join("-" * (x + 2) for x in w) + "|"

    def line(cells):
        return "| " + " | ".join(c.ljust(w[i]) for i, c in enumerate(cells)) + " |"
    return "\n".join([border, line(headers), middle] + [line(r) for r in rows] + [border])


def render_table(sec: Section, width: int = 50, style: str = "psql") -> str:
    def cut(s):
        s = s.replace("\n", " ")
        return s if not width or len(s) <= width else s[: width - 1] + "…"
    headers = [header_of(sec, col) for col in sec.columns]
    rows = [[cut(_cell(r.get(col))) for col in sec.columns] for r in sec.rows]
    if _tabulate is not None:
        return _tabulate(rows, headers=headers, tablefmt=style, disable_numparse=True)
    return _simple_grid(headers, rows)


def print_table(sec: Section, width: int = 50, style: str = "psql"):
    print(f"\n{sec.title} ({len(sec.rows)})")
    if not sec.rows:
        print("  (no data)")
        return
    print(render_table(sec, width, style))


def make_meta(c: Collector, command: str) -> dict:
    return {"tool": f"{PROG} {__version__}", "command": command,
            "grid_url": c.w.url, "wapi_version": c.w.version,
            "dns_view": c.view, "network_view": c.network_view, "timestamp": now_iso(),
            "elapsed_seconds": None if c.elapsed is None else round(c.elapsed, 3),
            "wapi_queries": c.progress.queries,
            "errors": c.errors,
            "unsupported_fields": {k: sorted(v) for k, v in c.w.dropped_fields.items()}}


def result_to_json(r: Result, meta: dict) -> dict:
    summary = {k: v for k, v in r.summary.items() if not k.startswith("_")}
    out = {"meta": meta, "summary": summary,
           "sections": {s.name: s.rows for s in r.sections}}
    if r.tree:
        out["tree"] = r.tree
    if r.findings:
        out["findings"] = [asdict(f) for f in r.findings]
    if "_hits" in r.summary:
        out["results"] = r.summary["_hits"]
    return out


def write_csvs(r: Result, outdir: str, prefix: str = ""):
    os.makedirs(outdir, exist_ok=True)
    for s in r.sections:
        path = os.path.join(outdir, f"{prefix}{s.name}.csv")
        with open(path, "w", newline="", encoding="utf-8-sig") as f:
            wr = csv.writer(f)
            wr.writerow([header_of(s, c) for c in s.columns])
            for row in s.rows:
                wr.writerow([_cell(row.get(c)) for c in s.columns])


HTML_CSS = """
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:24px;color:#1d2433;background:#fafbfc}
h1{margin:0 0 4px}h2{margin-top:32px;border-bottom:1px solid #d8dde6;padding-bottom:4px}
.meta{color:#5b6475;font-size:13px}.cards{display:flex;gap:12px;flex-wrap:wrap;margin:16px 0}
.card{background:#fff;border:1px solid #d8dde6;border-radius:8px;padding:10px 16px;min-width:110px}
.card b{display:block;font-size:22px}.card span{font-size:12px;color:#5b6475}
table{border-collapse:collapse;width:100%;font-size:13px;background:#fff}
th,td{border:1px solid #e3e7ee;padding:4px 8px;text-align:left;vertical-align:top}
th{background:#f0f2f6;position:sticky;top:0;cursor:pointer}tr:nth-child(even) td{background:#fafbfd}
pre{background:#fff;border:1px solid #d8dde6;padding:12px;overflow:auto;font-size:12px;max-height:600px}
.CRIT{color:#fff;background:#c0392b;padding:1px 6px;border-radius:4px}
.WARN{color:#000;background:#f1c40f;padding:1px 6px;border-radius:4px}
.INFO{color:#fff;background:#2980b9;padding:1px 6px;border-radius:4px}
input.f{margin:6px 0;padding:4px 8px;width:280px}details{margin:8px 0}
"""

HTML_JS = """
document.querySelectorAll('input.f').forEach(inp=>{inp.addEventListener('input',()=>{
 const q=inp.value.toLowerCase();inp.nextElementSibling.querySelectorAll('tbody tr').forEach(tr=>{
 tr.style.display=tr.textContent.toLowerCase().includes(q)?'':'none'})})});
document.querySelectorAll('th').forEach(th=>th.addEventListener('click',()=>{
 const tb=th.closest('table').tBodies[0],i=[...th.parentNode.children].indexOf(th),
 asc=th.dataset.asc!=='1';th.dataset.asc=asc?'1':'0';
 [...tb.rows].sort((a,b)=>{const x=a.cells[i].textContent,y=b.cells[i].textContent,
 nx=parseFloat(x),ny=parseFloat(y);const r=(!isNaN(nx)&&!isNaN(ny))?nx-ny:x.localeCompare(y);
 return asc?r:-r}).forEach(r=>tb.appendChild(r))}));
"""


def render_html(r: Result, meta: dict) -> str:
    e = html.escape
    out = ["<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>",
           f"<title>{PROG}</title>", f"<style>{HTML_CSS}</style></head><body>",
           "<h1>Infoblox audit</h1>",
           f"<div class='meta'>Grid: {e(str(meta['grid_url']))} · "
           f"WAPI v{e(str(meta['wapi_version']))} · {e(meta['timestamp'])} · "
           f"{e(meta['tool'])}</div>"]
    est = r.summary.get("structure", {})
    fnd = r.summary.get("findings", {})
    out.append("<div class='cards'>")
    for k, v in list(est.items()) + [("CRIT findings", fnd.get("CRIT", 0)),
                                     ("WARN findings", fnd.get("WARN", 0)),
                                     ("INFO findings", fnd.get("INFO", 0))]:
        out.append(f"<div class='card'><b>{e(str(v))}</b>"
                   f"<span>{e(k.replace('_', ' '))}</span></div>")
    out.append("</div>")

    def table(sec: Section):
        out.append(f"<h2>{e(sec.title)} ({len(sec.rows)})</h2>")
        if not sec.rows:
            out.append("<p class='meta'>No data.</p>")
            return
        out.append("<input class='f' placeholder='Filter…'><table><thead><tr>")
        out.extend(f"<th>{e(header_of(sec, c))}</th>" for c in sec.columns)
        out.append("</tr></thead><tbody>")
        for row in sec.rows:
            out.append("<tr>")
            for c in sec.columns:
                v = _cell(row.get(c))
                out.append(f"<td><span class='{e(v)}'>{e(v)}</span></td>"
                           if c == "severity" else f"<td>{e(v)}</td>")
            out.append("</tr>")
        out.append("</tbody></table>")

    first = ["findings_summary", "findings"]
    for name in first:
        for s in r.sections:
            if s.name == name:
                table(s)
    out.append("<h2>Structure</h2><pre>" + e("\n".join(r.tree)) + "</pre>")
    for s in r.sections:
        if s.name not in first:
            table(s)
    if meta.get("errors") or meta.get("unsupported_fields"):
        out.append("<h2>Query warnings</h2><details><summary>"
                   f"{len(meta.get('errors', []))} failed query(ies)</summary><pre>"
                   + e("\n".join(meta.get("errors", []))) + "</pre></details>")
        if meta.get("unsupported_fields"):
            out.append("<details><summary>Fields not supported by this WAPI version"
                       "</summary><pre>" + e(json.dumps(meta["unsupported_fields"],
                                                        indent=2)) + "</pre></details>")
    out.append(f"<script>{HTML_JS}</script></body></html>")
    return "\n".join(out)


def print_summary(r: Result, c: Collector):
    summ = {k: v for k, v in r.summary.items() if not k.startswith("_")}
    if summ:
        print("\nSummary: " + "  ".join(
            f"{k}={json.dumps(v, ensure_ascii=False) if isinstance(v, (dict, list)) else v}"
            for k, v in summ.items()))
    if c.elapsed is not None:
        print(_elapsed_text(c))
    if c.errors:
        print(f"{len(c.errors)} query(ies) failed (use -v for details).", file=sys.stderr)
        if c.verbose:
            for err in c.errors:
                print(f"  - {err}", file=sys.stderr)


def _elapsed_note(c: Collector):
    if c.elapsed is not None:
        print(_elapsed_text(c),
              file=sys.stderr)


def emit(r: Result, c: Collector, args):
    meta = make_meta(c, r.command)
    if r.command == "report":
        print_summary(r, c)
        return
    if args.format == "json":
        data = json.dumps(result_to_json(r, meta), indent=2, ensure_ascii=False, default=str)
        if args.output and args.output != "-":
            if os.path.dirname(args.output):
                os.makedirs(os.path.dirname(args.output), exist_ok=True)
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(data)
            print(f"JSON saved to {args.output}", file=sys.stderr)
            _elapsed_note(c)
        else:
            print(data)
        return
    if args.format == "csv":
        outdir = args.output or f"infoblox_audit_{r.command}"
        write_csvs(r, outdir, prefix=f"{r.command}_")
        print(f"CSV files saved to {outdir}/", file=sys.stderr)
        _elapsed_note(c)
        return
    print(f"{PROG} · {r.command} · {meta['grid_url']} · WAPI v{meta['wapi_version']}")
    if r.tree:
        print()
        print("\n".join(r.tree))
        if not getattr(args, "tables", False):
            print_summary(r, c)
            return
    for s in r.sections:
        print_table(s, args.width, args.table_style)
    print_summary(r, c)
    if getattr(args, "details", False) and "_hits" in r.summary:
        for h in r.summary["_hits"]:
            print(f"\n[{h['section']}] [{h['objtype']}] {h['name']}  (query: {h['query']})")
            print(json.dumps(h["details"], indent=2, ensure_ascii=False))


# ==========================================================================
# CLI
# ==========================================================================

COMMON_DEFAULTS = {
    "url": None, "user": None, "password": None, "wapi_version": None, "config": None,
    "insecure": False, "timeout": None, "view": None, "network_view": None,
    "format": "table", "output": None, "limit": DEFAULT_LIMIT, "width": 50,
    "table_style": "psql", "verbose": False, "no_progress": False,
}


def add_common(p: argparse.ArgumentParser, suppress: bool):
    """Common options, accepted before or after the command. On subcommands the
    default is SUPPRESS so it does not overwrite a value given before the command."""
    def d(name):
        return argparse.SUPPRESS if suppress else COMMON_DEFAULTS[name]

    g = p.add_argument_group("connection")
    g.add_argument("--url", default=d("url"),
                   help="Grid Master URL or host name (https:// is assumed)")
    g.add_argument("--host", dest="url", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    g.add_argument("-u", "--user", default=d("user"),
                   help="WAPI user (a read-only user is recommended)")
    g.add_argument("-p", "--password", nargs="?", const=PROMPT, default=d("password"),
                   help="WAPI password. Without a value it is prompted for. Prefer the "
                        "prompt or INFOBLOX_PASSWORD: a value here stays in your shell history")
    g.add_argument("--wapi-version", default=d("wapi_version"),
                   help="WAPI version, e.g. 2.12, or 'auto' (default: highest the Grid supports)")
    g.add_argument("--config", default=d("config"), help="INI file (default ~/.infoblox.ini)")
    g.add_argument("-k", "--insecure", action="store_true", default=d("insecure"),
                   help="Do not verify the TLS certificate (lab only)")
    g.add_argument("--timeout", type=int, default=d("timeout"),
                   help=f"HTTP timeout in seconds (default {DEFAULT_TIMEOUT})")
    o = p.add_argument_group("filters and output")
    o.add_argument("--view", default=d("view"), help="DNS view (default: all)")
    o.add_argument("--network-view", default=d("network_view"),
                   help="Network view (default: all)")
    o.add_argument("--format", choices=["table", "json", "csv"], default=d("format"),
                   help="Output format (default: table)")
    o.add_argument("-o", "--output", default=d("output"),
                   help="JSON file or CSV folder ('-' = stdout)")
    o.add_argument("--limit", type=int, default=d("limit"),
                   help=f"Max objects per object type (default {DEFAULT_LIMIT})")
    o.add_argument("--width", type=int, default=d("width"),
                   help="Max column width in tables, 0 = no limit (default 50)")
    o.add_argument("--table-style", default=d("table_style"),
                   help="tabulate style: psql (default), grid, simple, github, "
                        "fancy_grid, plain...")
    o.add_argument("--no-progress", action="store_true", default=d("no_progress"),
                   help="Do not show the progress bar (it is only drawn on a terminal, "
                        "on stderr)")
    o.add_argument("-v", "--verbose", action="store_true", default=d("verbose"),
                   help="Show WAPI details and failed queries")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog=PROG,
        description="Read-only audit of Infoblox NIOS (IPAM, DHCP, DNS) through WAPI. "
                    "Run it without a command for the interactive mode.",
        epilog=f"Example: {PROG} --url gm.example.com   (asks for user, password and mode)")
    ap.add_argument("--version", action="version", version=f"{PROG} {__version__}")
    add_common(ap, suppress=False)
    sub = ap.add_subparsers(dest="command", metavar="COMMAND")

    def sp(name, help_):
        p = sub.add_parser(name, help=help_, description=help_)
        add_common(p, suppress=True)
        return p

    sp("info", "WAPI version, Grid and members")

    p = sp("structure", "Full Grid tree")
    p.add_argument("--depth", type=int, default=0, help="Container levels to show (0 = all)")
    p.add_argument("--no-ranges", action="store_true", help="Hide DHCP ranges in the tree")
    p.add_argument("--max-zones", type=int, default=50,
                   help="Zones listed per type and view (0 = all; default 50)")
    p.add_argument("--tables", action="store_true", help="Also print the tables")

    p = sp("ipam", "Networks and containers")
    p.add_argument("--min-util", type=float, help="Only utilization >= N %%")
    p.add_argument("--filter", help="Regex over any column (network, comment, EA...)")
    p.add_argument("--no-containers", action="store_true", help="Networks only")

    p = sp("dhcp", "Ranges, failover, fixed addresses, leases")
    p.add_argument("--min-util", type=float, help="Only ranges with utilization >= N %%")
    p.add_argument("--fixed", action="store_true", help="List every fixed address")
    p.add_argument("--leases", action="store_true", help="Lease summary per network and state")
    p.add_argument("--lease-limit", type=int, default=50000,
                   help="Max leases read with --leases (default 50000)")

    p = sp("dns", "DNS views, zones, NS groups, records")
    p.add_argument("--filter", help="Regex over the zone name")
    p.add_argument("--zone", help="List the records of this zone (allrecords)")
    p.add_argument("--count-records", action="store_true",
                   help="Count records per authoritative zone (slow on large Grids)")

    p = sp("search", "Search by FQDN, IP, MAC or text (one or many entries)")
    p.add_argument("query", nargs="*",
                   help="One or more FQDNs, IPs (v4/v6), MACs (aa:bb:cc:dd:ee:ff, aa-bb-..., "
                        "aabb.ccdd.eeff), partial MACs/OUIs (00:50:56) or text")
    p.add_argument("-hf", "--hostfile", metavar="FILE",
                   help="File with one entry per line ('#' comments; /etc/hosts format "
                        "works). '-' reads stdin")
    p.add_argument("-t", "--type", metavar="TYPE",
                   help="Only these sections: dns, ipam, dhcp (comma-separated). Also skips "
                        "the queries of the other sections")
    p.add_argument("--global", dest="use_global", action="store_true",
                   help="Also use the WAPI 'search' object (Grid Manager Global Search)")
    p.add_argument("--no-fallback", action="store_true",
                   help="Do not fall back to WAPI Global Search when the specific lookups "
                        "of an entry find nothing")
    p.add_argument("--regex", action="store_true", help="Treat entries as regular expressions")
    p.add_argument("--no-follow", action="store_true",
                   help="For MACs: do not follow the IPs found (DNS, network, PTR)")
    p.add_argument("--details", action="store_true", help="Print every field of each object")
    p.add_argument("--layout", choices=["gui", "classic"], default="gui",
                   help="gui (default): Grid Manager Global Search columns; "
                        "classic: type/object type/name/value/view")

    def audit_opts(p):
        p.add_argument("--warn", type=float, default=80.0,
                       help="WARN utilization threshold %% (default 80)")
        p.add_argument("--crit", type=float, default=90.0,
                       help="CRIT utilization threshold %% (default 90)")
        p.add_argument("--deep", action="store_true",
                       help="Look for IP conflicts network by network (slow)")
        p.add_argument("--deep-max", type=int, default=200,
                       help="Networks to check with --deep (default 200)")
        p.add_argument("-t", "--type", metavar="TYPE",
                       help="Only checks of these areas: grid, dns, ipam, dhcp (comma-separated)")

    p = sp("audit", "Audit findings")
    audit_opts(p)
    p.add_argument("--min-severity", choices=["CRIT", "WARN", "INFO"],
                   help="Show only this severity or higher")

    p = sp("report", "Full HTML/JSON/CSV report")
    audit_opts(p)
    p.add_argument("--out", default=f"infoblox_audit_{datetime.now():%Y%m%d_%H%M}",
                   help="Output folder (default infoblox_audit_YYYYMMDD_HHMM)")
    p.add_argument("--leases", action="store_true", help="Include the lease summary")
    p.add_argument("--lease-limit", type=int, default=50000)
    return ap


COMMANDS = {"info": cmd_info, "structure": cmd_structure, "ipam": cmd_ipam,
            "dhcp": cmd_dhcp, "dns": cmd_dns, "search": cmd_search,
            "audit": cmd_audit, "report": cmd_report}
MODES = ["search", "structure", "ipam", "dhcp", "dns", "audit", "report", "info"]


def fill_common(args: argparse.Namespace) -> argparse.Namespace:
    for k, v in COMMON_DEFAULTS.items():
        if not hasattr(args, k):
            setattr(args, k, v)
    return args


def connect(args, interactive: bool = False) -> Wapi:
    cfg = load_config(args, interactive=interactive)
    w = Wapi(cfg["url"], cfg["user"], cfg["password"], cfg["version"], cfg["verify"],
             cfg["timeout"], verbose=args.verbose)
    w.negotiate()
    return w


def run_command(w: Wapi, args) -> None:
    c = Collector(w, view=args.view, network_view=args.network_view,
                  limit=args.limit, verbose=args.verbose)
    c.progress = Progress(enabled=not args.no_progress, label=args.command.capitalize())
    try:
        r = COMMANDS[args.command](c, args)
    finally:
        c.progress.clear()
    c.elapsed = time.monotonic() - c.progress.start
    emit(r, c, args)


def _yn(prompt: str) -> bool:
    return _ask(f"{prompt} (y/N)", "n").lower().startswith("y")


def interactive_args(mode: str) -> list[str]:
    """Ask the questions of a mode and turn the answers into CLI arguments."""
    extra: list[str] = []
    if mode == "search":
        q = _ask("Query: FQDN, IP, MAC or text (several separated by spaces), "
                 "or @file for a hostfile")
        if q.startswith("@"):
            extra += ["-hf", os.path.expanduser(q[1:].strip())]
        else:
            extra += q.split()
        t = _ask("Type filter (all, dns, ipam, dhcp)", "all")
        if t != "all":
            extra += ["--type", t]
        if _yn("Also use WAPI Global Search?"):
            extra.append("--global")
    elif mode == "structure":
        extra += ["--depth", _ask("Container depth (0 = all)", "0")]
    elif mode == "ipam":
        mu = _ask("Minimum utilization % (blank = all)")
        if mu:
            extra += ["--min-util", mu]
        flt = _ask("Filter regex (blank = none)")
        if flt:
            extra += ["--filter", flt]
    elif mode == "dhcp":
        mu = _ask("Minimum range utilization % (blank = all)")
        if mu:
            extra += ["--min-util", mu]
        if _yn("List fixed addresses?"):
            extra.append("--fixed")
        if _yn("Include lease summary?"):
            extra.append("--leases")
    elif mode == "dns":
        flt = _ask("Zone filter regex (blank = all)")
        if flt:
            extra += ["--filter", flt]
        z = _ask("List the records of zone (blank = none)")
        if z:
            extra += ["--zone", z]
    elif mode == "audit":
        t = _ask("Areas (all, grid, dns, ipam, dhcp)", "all")
        if t != "all":
            extra += ["--type", t]
        extra += ["--min-severity", _ask("Minimum severity (CRIT, WARN, INFO)", "INFO").upper()]
    elif mode == "report":
        extra += ["--out", _ask("Output folder",
                                f"infoblox_audit_{datetime.now():%Y%m%d_%H%M}")]
    return extra


def interactive(ap: argparse.ArgumentParser, top: argparse.Namespace) -> int:
    print(f"{PROG} {__version__} · interactive mode (type 'quit' or press Ctrl+C to exit)")
    w = connect(top, interactive=True)
    print(f"Connected to {w.url} · WAPI v{w.version}")
    while True:
        try:
            mode = _ask(f"\nMode [{', '.join(MODES)}, quit]", "search").lower()
        except KeyboardInterrupt:
            print()
            return 0
        if mode in ("q", "quit", "exit"):
            return 0
        if mode not in MODES:
            print(f"Unknown mode '{mode}'.")
            continue
        try:
            sub = ap.parse_args([mode] + interactive_args(mode))
        except SystemExit:
            continue
        except KeyboardInterrupt:
            print()
            continue
        for k in COMMON_DEFAULTS:
            setattr(sub, k, getattr(top, k))
        try:
            run_command(w, sub)
        except KeyboardInterrupt:
            print("\n(interrupted)")
        except SystemExit as e:
            if e.code not in (0, None):
                print(e.code, file=sys.stderr)
        except (WapiError, requests.RequestException, OSError) as e:
            print(f"Error: {e}", file=sys.stderr)


def main(argv=None) -> int:
    ap = build_parser()
    args = fill_common(ap.parse_args(argv))
    try:
        if args.command is None:
            return interactive(ap, args)
        run_command(connect(args), args)
    except requests.exceptions.SSLError as e:
        sys.exit(f"TLS error: {e}\nSet INFOBLOX_CA_BUNDLE to the Grid CA certificate, "
                 "or use -k/--insecure in a lab only.")
    except requests.exceptions.ConnectionError as e:
        sys.exit(f"Cannot connect to the Grid: {e}")
    except WapiError as e:
        if e.status == 401:
            sys.exit("Authentication failed (401). Check user and password.")
        raise
    except KeyboardInterrupt:
        return 130
    return 0


def cli() -> None:
    """Entry point of the `infoblox-audit` command (installed with pip)."""
    try:
        sys.exit(main())
    except BrokenPipeError:  # e.g. when the output is cut with | head
        sys.stderr.close()
        sys.exit(0)


if __name__ == "__main__":
    cli()
