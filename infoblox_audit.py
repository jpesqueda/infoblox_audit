#!/usr/bin/env python3
"""
infoblox_audit - Auditoría de solo lectura de Infoblox NIOS vía WAPI.

Comandos:
    info       Versión WAPI, Grid y miembros (con estado de servicios)
    structure  Árbol del Grid: miembros, network views, contenedores, redes,
               rangos, vistas DNS y zonas
    ipam       Redes y contenedores con utilización y atributos extensibles
    dhcp       Rangos, failover, miembros DHCP, fixed addresses, leases
    dns        Vistas, zonas (auth/forward/delegated/stub), NS groups, registros
    search     Búsqueda global por FQDN, IP o texto (DNS + IPAM + DHCP)
    audit      Hallazgos: utilización alta, servicios caídos, objetos
               deshabilitados, rangos sin servidor, higiene de datos...
    report     Todo lo anterior a una carpeta: JSON + HTML + CSV

Ejemplos:
    python infoblox_audit.py info
    python infoblox_audit.py structure --network-view default
    python infoblox_audit.py ipam --min-util 80
    python infoblox_audit.py dns --zone peski.mx
    python infoblox_audit.py search peskicorp.peski.mx
    python infoblox_audit.py audit --warn 75 --crit 90
    python infoblox_audit.py report --out ./reporte_infoblox

Configuración (prioridad): argumentos > variables de entorno INFOBLOX_* >
~/.infoblox.ini (sección [infoblox]). Si falta la contraseña se pide sin
mostrarla. Todas las consultas son GET: la herramienta nunca modifica el Grid.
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
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Iterable

import requests

__version__ = "1.0.0"
DEFAULT_WAPI_VERSION = "auto"
FALLBACK_WAPI_VERSION = "2.12"
DEFAULT_TIMEOUT = 60
PAGE_SIZE = 1000
DEFAULT_LIMIT = 100000


# ==========================================================================
# Configuración
# ==========================================================================

def _truthy(value: str | None, default: bool = True) -> bool:
    if value is None or value == "":
        return default
    return value.strip().lower() not in ("0", "false", "no", "off")


def load_config(args: argparse.Namespace) -> dict[str, Any]:
    ini = configparser.ConfigParser()
    ini_path = args.config or os.path.expanduser("~/.infoblox.ini")
    if os.path.exists(ini_path):
        ini.read(ini_path)
    sec = ini["infoblox"] if ini.has_section("infoblox") else {}

    def pick(cli_val, env_name, ini_key, default=None):
        if cli_val not in (None, ""):
            return cli_val
        if os.environ.get(env_name):
            return os.environ[env_name]
        if sec and sec.get(ini_key):
            return sec.get(ini_key)
        return default

    host = pick(args.host, "INFOBLOX_HOST", "host")
    user = pick(args.user, "INFOBLOX_USER", "user")
    password = pick(None, "INFOBLOX_PASSWORD", "password")
    version = pick(args.wapi_version, "INFOBLOX_WAPI_VERSION", "wapi_version",
                   DEFAULT_WAPI_VERSION)
    ca_bundle = pick(None, "INFOBLOX_CA_BUNDLE", "ca_bundle")
    verify: bool | str = _truthy(pick(None, "INFOBLOX_VERIFY_SSL", "verify_ssl"))
    if args.insecure:
        verify = False
    elif verify and ca_bundle:
        verify = ca_bundle

    if not host:
        sys.exit("Falta el host del Grid: usa --host, INFOBLOX_HOST o ~/.infoblox.ini")
    if not user:
        sys.exit("Falta el usuario: usa --user, INFOBLOX_USER o ~/.infoblox.ini")
    if not password:
        password = getpass.getpass(f"Contraseña de {user}@{host}: ")

    return {"host": host, "user": user, "password": password,
            "version": str(version).lstrip("vV"), "verify": verify,
            "timeout": int(pick(args.timeout, "INFOBLOX_TIMEOUT", "timeout",
                                DEFAULT_TIMEOUT))}


# ==========================================================================
# Cliente WAPI de solo lectura, tolerante a diferencias de versión
# ==========================================================================

class WapiError(Exception):
    def __init__(self, msg: str, status: int = 0):
        super().__init__(msg)
        self.status = status


def _vtuple(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", str(v)))


class Wapi:
    """Solo hace GET. Detecta versión, filtra campos que la versión no
    soporta (vía _schema) y pagina resultados grandes."""

    def __init__(self, host: str, user: str, password: str, version: str,
                 verify: bool | str = True, timeout: int = DEFAULT_TIMEOUT,
                 verbose: bool = False):
        base = host if host.startswith("http") else f"https://{host}"
        self.root = f"{base.rstrip('/')}/wapi"
        self.s = requests.Session()
        self.s.auth = (user, password)
        self.s.verify = verify
        self.s.headers["Accept"] = "application/json"
        self.timeout = timeout
        self.verbose = verbose
        self.requested_version = version
        self.version = version if version != "auto" else FALLBACK_WAPI_VERSION
        self.supported_versions: list[str] = []
        self.supported_objects: set[str] | None = None
        self._schema: dict[str, set[str] | None] = {}
        self.dropped_fields: dict[str, set[str]] = defaultdict(set)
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
            raise WapiError("401 no autorizado: revisa usuario/contraseña", 401)
        if not r.ok:
            try:
                msg = r.json().get("text") or r.text
            except ValueError:
                msg = r.text
            raise WapiError(f"HTTP {r.status_code}: {msg.strip()[:300]}", r.status_code)
        try:
            return r.json()
        except ValueError:
            raise WapiError(f"Respuesta no JSON de {url}")

    # ---- versión ----
    def negotiate(self) -> str:
        """Pregunta al Grid qué versiones WAPI soporta y elige una."""
        info = None
        for v in dict.fromkeys([self.version, FALLBACK_WAPI_VERSION, "2.5", "1.0"]):
            try:
                info = self._raw(f"{self.root}/v{v}/", {"_schema": "1"})
                break
            except WapiError as e:
                if e.status == 401:
                    raise
                self._log(f"_schema en v{v} falló: {e}")
        if not info:
            self._log(f"No se pudo leer _schema; se usa v{self.version}")
            return self.version
        self.supported_versions = sorted(info.get("supported_versions", []), key=_vtuple)
        if self.supported_versions:
            if self.requested_version == "auto":
                self.version = self.supported_versions[-1]
            elif self.requested_version not in self.supported_versions:
                older = [v for v in self.supported_versions
                         if _vtuple(v) <= _vtuple(self.requested_version)]
                new = older[-1] if older else self.supported_versions[-1]
                print(f"[aviso] El Grid no soporta WAPI v{self.requested_version}; "
                      f"se usa v{new}", file=sys.stderr)
                self.version = new
        try:
            objs = self._raw(f"{self.base}/", {"_schema": "1"}).get("supported_objects")
            self.supported_objects = set(objs) if objs else None
        except WapiError as e:
            self._log(f"supported_objects no disponible: {e}")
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
                self._log(f"_schema de {objtype} no disponible: {e}")
                self._schema[objtype] = None
        return self._schema[objtype]

    # ---- lectura ----
    def get(self, objtype: str, params: dict[str, Any] | None = None,
            fields: Iterable[str] | None = None, limit: int = DEFAULT_LIMIT) -> list[dict]:
        if not self.supports(objtype):
            raise WapiError(f"{objtype}: objeto no soportado en WAPI v{self.version}")
        p = dict(params or {})
        fields = list(fields or [])
        if fields:
            known = self.fields_of(objtype)
            if known is not None:
                drop = [f for f in fields if f not in known]
                if drop:
                    self.dropped_fields[objtype].update(drop)
                    self._log(f"{objtype}: campos no soportados ignorados: {drop}")
                fields = [f for f in fields if f in known]
            if fields:
                p["_return_fields+"] = ",".join(fields)
        try:
            return self._paged(objtype, p, limit)
        except WapiError as e:
            msg = str(e).lower()
            if e.status == 400 and "_return_fields+" in p and (
                    "field" in msg or "unknown argument" in msg):
                self._log(f"{objtype}: reintento sin campos extra ({e})")
                p.pop("_return_fields+")
                return self._paged(objtype, p, limit)
            raise WapiError(f"{objtype}: {e}", e.status)

    def _paged(self, objtype: str, p: dict, limit: int) -> list[dict]:
        url = f"{self.base}/{objtype}"
        if _vtuple(self.version) >= (1, 5):
            q = dict(p, _paging="1", _return_as_object="1",
                     _max_results=min(PAGE_SIZE, limit))
            try:
                out: list[dict] = []
                data = self._raw(url, q)
                while True:
                    out.extend(data.get("result", []) if isinstance(data, dict) else data)
                    nxt = data.get("next_page_id") if isinstance(data, dict) else None
                    if not nxt or len(out) >= limit:
                        return out[:limit]
                    data = self._raw(url, {"_page_id": nxt})
            except WapiError as e:
                if e.status != 400 or "pag" not in str(e).lower():
                    raise
                self._log(f"{objtype}: sin paginación ({e})")
        # Sin paginación: _max_results negativo = truncar sin error
        data = self._raw(url, dict(p, _max_results=-abs(limit)))
        if isinstance(data, dict):
            data = data.get("result", [data])
        return data


# ==========================================================================
# Utilidades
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
    """WAPI devuelve 'utilization' en décimas de porcentaje (425 = 42.5%)."""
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


# ==========================================================================
# Modelo de salida común a todos los comandos
# ==========================================================================

@dataclass
class Section:
    name: str
    columns: list[str]
    rows: list[dict]
    title: str = ""
    headers: dict = field(default_factory=dict)   # columna -> encabezado visible


@dataclass
class Finding:
    severity: str    # CRIT | WARN | INFO
    check: str
    obj: str
    detail: str
    view: str = ""


@dataclass
class Result:
    command: str
    sections: list[Section] = field(default_factory=list)
    tree: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    summary: dict = field(default_factory=dict)

    def add(self, name, columns, rows, title=""):
        self.sections.append(Section(name, columns, rows, title or name))


# ==========================================================================
# Recolector: hace las consultas y nunca se detiene por un error puntual
# ==========================================================================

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

    def q(self, objtype, params=None, fields=None, optional=False, limit=None):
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
                print(f"[aviso] {e}", file=sys.stderr)
            return []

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
        return self.cached(ot, lambda: self.q(ot, self.netp(), fields=[
            "network", "network_view", "comment", "extattrs", "utilization"]
            if not v6 else ["network", "network_view", "comment", "extattrs"],
            optional=v6))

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
# Comandos
# ==========================================================================

def _node_status(m: dict) -> tuple[str, list[str]]:
    """Devuelve (estado del nodo, lista de servicios con problema)."""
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
        hw = ", ".join(filter(None, {(n.get("hwmodel") or n.get("hwtype") or "")
                                     for n in m.get("node_info", []) or []}))
        rows.append({
            "host_name": hn,
            "ipv4": (m.get("vip_setting") or {}).get("address", ""),
            "ipv6": (m.get("ipv6_setting") or {}).get("virtual_ip", ""),
            "rol": "Grid Master" if m.get("upgrade_group") == "Grid Master" else (
                "GM candidate" if m.get("master_candidate") else "member"),
            "plataforma": m.get("platform", ""),
            "hardware": hw,
            "ha": "sí" if m.get("enable_ha") else "no",
            "nios": versions.get(hn, ""),
            "dns": {True: "on", False: "off"}.get(dns_on.get(hn), "?"),
            "dhcp": {True: "on", False: "off"}.get(dhcp_on.get(hn), "?"),
            "estado": node,
            "alertas": ", ".join(bad),
            "comment": m.get("comment", ""),
        })
    return rows


MEMBER_COLS = ["host_name", "ipv4", "rol", "plataforma", "hardware", "ha", "nios",
               "dns", "dhcp", "estado", "alertas"]


def cmd_info(c: Collector, args) -> Result:
    r = Result("info")
    g = c.grid()
    r.summary = {
        "grid": (g[0].get("name") if g else "") or "",
        "wapi_version": c.w.version,
        "wapi_supported_versions": c.w.supported_versions,
    }
    r.add("members", MEMBER_COLS, _member_rows(c), "Miembros del Grid")
    return r


def _net_row(n: dict, kind: str) -> dict:
    return {
        "tipo": kind,
        "network": n.get("network", ""),
        "network_view": n.get("network_view", ""),
        "util_%": util_pct(n.get("utilization")),
        "dhcp_util_%": util_pct(n.get("dhcp_utilization")),
        "hosts": n.get("total_hosts", ""),
        "dhcp_members": members_str(n.get("members")),
        "disable": "sí" if n.get("disable") else "",
        "comment": n.get("comment", ""),
        "extattrs": ea_str(n.get("extattrs")),
    }


NET_COLS = ["tipo", "network", "network_view", "util_%", "dhcp_util_%", "dhcp_members",
            "disable", "comment", "extattrs"]


def _range_row(rg: dict) -> dict:
    srv = rg.get("server_association_type", "")
    target = {"MEMBER": member_name(rg.get("member")),
              "FAILOVER": rg.get("failover_association", ""),
              "MS_SERVER": member_name(rg.get("ms_server")),
              "MS_FAILOVER": rg.get("failover_association", "")}.get(srv, "")
    return {
        "rango": f"{rg.get('start_addr', '')} - {rg.get('end_addr', '')}",
        "network": rg.get("network", ""),
        "network_view": rg.get("network_view", ""),
        "name": rg.get("name", ""),
        "servidor": f"{srv}: {target}" if target else (srv or ""),
        "util_%": util_pct(rg.get("dhcp_utilization")),
        "estado_util": rg.get("dhcp_utilization_status", ""),
        "disable": "sí" if rg.get("disable") else "",
        "comment": rg.get("comment", ""),
    }


RANGE_COLS = ["rango", "network", "network_view", "name", "servidor", "util_%",
              "disable", "comment"]


# ---------------- structure ----------------

def _ipnet(s: str):
    try:
        return ipaddress.ip_network(s, strict=False)
    except ValueError:
        return None


def build_ip_tree(containers: list[dict], networks: list[dict], ranges: list[dict]):
    """Anida contenedores/redes por CIDR. Devuelve (raíces, hijos, rangos_por_red)."""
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
    sk = lambda k: (nodes[k]["net"].version, nodes[k]["net"])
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
    gname = (g[0].get("name") if g else "") or c.w.base.split("/wapi")[0]
    t.append(f"Grid: {gname}   (WAPI v{c.w.version})")

    # Miembros
    mrows = _member_rows(c)
    t.append(f"├── Miembros ({len(mrows)})")
    for i, m in enumerate(mrows):
        last = i == len(mrows) - 1
        svc = [s for s in ("dns", "dhcp") if m[s] == "on"]
        t.append(f"│   {'└──' if last else '├──'} {m['host_name']} {m['ipv4']} "
                 f"({m['rol']}, {m['plataforma'] or '?'}"
                 f"{', HA' if m['ha'] == 'sí' else ''}) "
                 f"servicios: {','.join(svc) or '-'}  estado: {m['estado']}"
                 + (f"  ⚠ {m['alertas']}" if m['alertas'] else ""))
    r.add("members", MEMBER_COLS, mrows, "Miembros")

    # IPAM
    nviews = c.network_views()
    if c.network_view:
        nviews = [v for v in nviews if v.get("name") == c.network_view] or \
                 [{"name": c.network_view}]
    conts = c.containers() + c.containers(v6=True)
    nets = c.networks() + c.networks(v6=True)
    rngs = c.ranges() + c.ranges(v6=True)
    t.append(f"├── IPAM / DHCP: {len(nviews)} network view(s), {len(conts)} contenedores, "
             f"{len(nets)} redes, {len(rngs)} rangos")
    max_depth = args.depth
    for vi, nv in enumerate(nviews):
        vname = nv.get("name", "")
        vlast = vi == len(nviews) - 1
        pv = "│   " + ("    " if vlast else "│   ")
        dnsv = nv.get("associated_dns_views") or []
        t.append(f"│   {'└──' if vlast else '├──'} Network view: {vname}"
                 f"{' (default)' if nv.get('is_default') else ''}"
                 + (f"  vistas DNS: {', '.join(dnsv)}" if dnsv else ""))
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
                dis = " (deshabilitada)" if o.get("disable") else ""
                extra = ""
                if nd["kind"] == "network" and o.get("members"):
                    extra = f"  dhcp: {members_str(o.get('members'))}"
                t.append(f"{prefix}{'└──' if last else '├──'} {label} {k}{_fmt_util(o)}"
                         f"{dis}{extra}{cm}")
                np_ = prefix + ("    " if last else "│   ")
                if max_depth and depth + 1 >= max_depth:
                    if kids:
                        t.append(f"{np_}└── … {len(kids)} objeto(s) más")
                    continue
                if nd["kind"] == "network" and not args.no_ranges:
                    rl = by_net.get(k, [])
                    for j, rg in enumerate(rl):
                        rr = _range_row(rg)
                        rlast = j == len(rl) - 1 and not kids
                        t.append(f"{np_}{'└──' if rlast else '├──'} [R] {rr['rango']}"
                                 f"{' [' + str(rr['util_%']) + '%]' if rr['util_%'] is not None else ''}"
                                 f"  {rr['servidor']}{' (deshabilitado)' if rr['disable'] else ''}")
                walk(kids, np_, depth + 1)

        walk(roots, pv, 0)

    r.add("networks", NET_COLS,
          [_net_row(x, "container") for x in conts] + [_net_row(x, "network") for x in nets],
          "Contenedores y redes")
    r.add("ranges", RANGE_COLS, [_range_row(x) for x in rngs], "Rangos DHCP")

    # DNS
    views = c.dns_views()
    if c.view:
        views = [v for v in views if v.get("name") == c.view] or [{"name": c.view}]
    zones = _all_zones(c)
    t.append(f"└── DNS: {len(views)} vista(s), {len(zones)} zonas")
    by_view: dict[str, list[dict]] = defaultdict(list)
    for z in zones:
        by_view[z["view"]].append(z)
    for vi, v in enumerate(views):
        vname = v.get("name", "")
        vlast = vi == len(views) - 1
        zl = sorted(by_view.get(vname, []), key=lambda z: (z["tipo"], z["fqdn"]))
        t.append(f"    {'└──' if vlast else '├──'} Vista DNS: {vname}"
                 f"{' (default)' if v.get('is_default') else ''}"
                 f"  network view: {v.get('network_view', '')}  zonas: {len(zl)}")
        pz = "    " + ("    " if vlast else "│   ")
        cnt = Counter(z["tipo"] for z in zl)
        for ti, (tipo, n) in enumerate(sorted(cnt.items())):
            tz = [z for z in zl if z["tipo"] == tipo]
            tlast = ti == len(cnt) - 1
            t.append(f"{pz}{'└──' if tlast else '├──'} {tipo} ({n})")
            pp = pz + ("    " if tlast else "│   ")
            show = tz if not args.max_zones else tz[:args.max_zones]
            for zi, z in enumerate(show):
                zlast = zi == len(show) - 1 and len(show) == len(tz)
                t.append(f"{pp}{'└──' if zlast else '├──'} {z['fqdn']}  {z['servidores']}"
                         f"{' (deshabilitada)' if z['disable'] else ''}")
            if len(show) < len(tz):
                t.append(f"{pp}└── … {len(tz) - len(show)} zona(s) más")
    r.add("dns_views", ["name", "network_view", "is_default", "disable", "comment"],
          [{"name": v.get("name", ""), "network_view": v.get("network_view", ""),
            "is_default": v.get("is_default", ""), "disable": v.get("disable", ""),
            "comment": v.get("comment", "")} for v in views], "Vistas DNS")
    r.add("zones", ZONE_COLS, zones, "Zonas DNS")
    r.summary = {"miembros": len(mrows), "network_views": len(nviews),
                 "contenedores": len(conts), "redes": len(nets), "rangos": len(rngs),
                 "vistas_dns": len(views), "zonas": len(zones)}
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
    rows.sort(key=lambda x: (x["network_view"], _ipnet(x["network"]).version
                             if _ipnet(x["network"]) else 9,
                             _ipnet(x["network"]) or ipaddress.ip_network("0.0.0.0/0")))
    r.add("networks", NET_COLS, rows, "Contenedores y redes")
    nv = [{"name": v.get("name", ""), "is_default": v.get("is_default", ""),
           "dns_views": ", ".join(v.get("associated_dns_views") or []),
           "comment": v.get("comment", ""), "extattrs": ea_str(v.get("extattrs"))}
          for v in c.network_views()
          if not c.network_view or v.get("name") == c.network_view]
    r.add("network_views", ["name", "is_default", "dns_views", "comment", "extattrs"], nv,
          "Network views")
    r.summary = {"network_views": len(nv), "objetos": len(rows),
                 "redes": sum(1 for x in rows if x["tipo"].startswith("network")),
                 "contenedores": sum(1 for x in rows if x["tipo"].startswith("container"))}
    return r


# ---------------- dhcp ----------------

def cmd_dhcp(c: Collector, args) -> Result:
    r = Result("dhcp")
    mrows = [m for m in _member_rows(c)]
    r.add("dhcp_members", ["host_name", "ipv4", "dhcp", "estado", "alertas"],
          mrows, "Miembros y servicio DHCP")
    rngs = [_range_row(x) for x in c.ranges() + c.ranges(v6=True)]
    if args.min_util is not None:
        rngs = [x for x in rngs if (x["util_%"] or 0) >= args.min_util]
    r.add("ranges", RANGE_COLS, rngs, "Rangos DHCP")
    fo = [{"name": f.get("name", ""),
           "primary": member_name(f.get("primary")) or f.get("primary", ""),
           "secondary": member_name(f.get("secondary")) or f.get("secondary", ""),
           "split": f.get("load_balance_split", ""),
           "mrd": f.get("max_response_delay", ""),
           "comment": f.get("comment", "")} for f in c.failovers()]
    r.add("failover", ["name", "primary", "secondary", "split", "mrd", "comment"], fo,
          "Asociaciones de failover")
    sn = [{"name": s.get("name", ""), "network_view": s.get("network_view", ""),
           "networks": ", ".join(n.get("_ref", "").split(":")[-1].split("/")[0]
                                 if isinstance(n, dict) else str(n)
                                 for n in s.get("networks", []) or []),
           "comment": s.get("comment", "")} for s in c.shared_networks()]
    r.add("shared_networks", ["name", "network_view", "networks", "comment"], sn,
          "Shared networks")
    dhcp_nets = [_net_row(n, "network") for n in c.networks() if n.get("members")]
    r.add("dhcp_networks", ["network", "network_view", "dhcp_util_%", "dhcp_members",
                            "comment"], dhcp_nets, "Redes con servidor DHCP asignado")
    fx = c.fixed_addresses()
    per_net = Counter((f.get("network_view", ""), f.get("network", "")) for f in fx)
    r.add("fixed_by_network", ["network_view", "network", "fixed_addresses"],
          [{"network_view": k[0], "network": k[1], "fixed_addresses": v}
           for k, v in sorted(per_net.items())], "Fixed addresses por red")
    if args.fixed:
        r.add("fixed_addresses", ["ipv4addr", "mac", "name", "network", "network_view",
                                  "disable", "comment"],
              [{"ipv4addr": f.get("ipv4addr", ""), "mac": f.get("mac", ""),
                "name": f.get("name", ""), "network": f.get("network", ""),
                "network_view": f.get("network_view", ""),
                "disable": "sí" if f.get("disable") else "",
                "comment": f.get("comment", "")} for f in fx], "Fixed addresses")
    if args.leases:
        leases = c.q("lease", c.netp(), fields=["address", "binding_state", "network",
                                                 "network_view", "client_hostname",
                                                 "hardware", "ends"],
                     limit=args.lease_limit)
        cnt = Counter((l.get("network_view", ""), l.get("network", ""),
                       l.get("binding_state", "")) for l in leases)
        r.add("lease_summary", ["network_view", "network", "binding_state", "leases"],
              [{"network_view": k[0], "network": k[1], "binding_state": k[2], "leases": v}
               for k, v in sorted(cnt.items())], "Resumen de leases")
        if len(leases) >= args.lease_limit:
            print(f"[aviso] Se alcanzó el límite de {args.lease_limit} leases; "
                  "usa --lease-limit para ampliarlo.", file=sys.stderr)
    r.summary = {"rangos": len(rngs), "failover": len(fo), "shared_networks": len(sn),
                 "redes_dhcp": len(dhcp_nets), "fixed_addresses": len(fx),
                 "miembros_dhcp_on": sum(1 for m in mrows if m["dhcp"] == "on")}
    return r


# ---------------- dns ----------------

ZONE_COLS = ["tipo", "fqdn", "view", "formato", "servidores", "ns_group", "disable",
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

    for z in c.zones_auth():
        out.append({"tipo": "authoritative", "fqdn": z.get("fqdn", ""),
                    "view": z.get("view", ""), "formato": z.get("zone_format", ""),
                    "servidores": srv(z), "ns_group": z.get("ns_group", "") or "",
                    "disable": "sí" if z.get("disable") else "",
                    "comment": z.get("comment", ""), "_raw": z})
    for z in c.zones_forward():
        fw = members_str(z.get("forward_to"))
        out.append({"tipo": "forward", "fqdn": z.get("fqdn", ""),
                    "view": z.get("view", ""), "formato": "",
                    "servidores": f"→ {fw}" + (f"  via {members_str(z.get('forwarding_servers'))}"
                                               if z.get("forwarding_servers") else ""),
                    "ns_group": z.get("ns_group", "") or "",
                    "disable": "sí" if z.get("disable") else "",
                    "comment": z.get("comment", ""), "_raw": z})
    for z in c.zones_delegated():
        out.append({"tipo": "delegated", "fqdn": z.get("fqdn", ""),
                    "view": z.get("view", ""), "formato": "",
                    "servidores": "→ " + members_str(z.get("delegate_to")),
                    "ns_group": "", "disable": "sí" if z.get("disable") else "",
                    "comment": z.get("comment", ""), "_raw": z})
    for z in c.zones_stub():
        out.append({"tipo": "stub", "fqdn": z.get("fqdn", ""),
                    "view": z.get("view", ""), "formato": "",
                    "servidores": "desde " + members_str(z.get("stub_from")),
                    "ns_group": "", "disable": "sí" if z.get("disable") else "",
                    "comment": z.get("comment", ""), "_raw": z})
    return out


def _strip_raw(rows):
    return [{k: v for k, v in r.items() if k != "_raw"} for r in rows]


def cmd_dns(c: Collector, args) -> Result:
    r = Result("dns")
    views = [{"name": v.get("name", ""), "network_view": v.get("network_view", ""),
              "is_default": v.get("is_default", ""), "recursion": v.get("recursion", ""),
              "disable": "sí" if v.get("disable") else "",
              "match_clients": len(v.get("match_clients") or []),
              "comment": v.get("comment", "")} for v in c.dns_views()
             if not c.view or v.get("name") == c.view]
    r.add("dns_views", ["name", "network_view", "is_default", "recursion", "disable",
                        "match_clients", "comment"], views, "Vistas DNS")
    zones = _all_zones(c)
    if args.filter:
        rx = re.compile(args.filter, re.I)
        zones = [z for z in zones if rx.search(z["fqdn"])]
    if args.count_records:
        for z in zones:
            if z["tipo"] == "authoritative":
                z["registros"] = len(c.zone_records(z["fqdn"], z["view"]))
    cols = ZONE_COLS + (["registros"] if args.count_records else [])
    r.add("zones", cols, _strip_raw(zones), "Zonas DNS")
    nsg = [{"name": n.get("name", ""),
            "primarios": members_str(n.get("grid_primary")) or
            members_str(n.get("external_primaries")),
            "secundarios": ", ".join(filter(None, [members_str(n.get("grid_secondaries")),
                                                   members_str(n.get("external_secondaries"))])),
            "comment": n.get("comment", "")} for n in c.ns_groups()]
    r.add("ns_groups", ["name", "primarios", "secundarios", "comment"], nsg, "NS groups")
    if args.zone:
        recs = c.zone_records(args.zone, args.view)
        r.add("records", ["name", "type", "address", "ttl", "view", "disabled", "comment"],
              [{"name": x.get("name", ""), "type": x.get("type", ""),
                "address": x.get("address", ""), "ttl": x.get("ttl", ""),
                "view": x.get("view", ""), "disabled": "sí" if x.get("disabled") else "",
                "comment": x.get("comment", "")} for x in recs],
              f"Registros de {args.zone}")
    r.summary = {"vistas": len(views), "zonas": len(zones),
                 **{f"zonas_{k}": v for k, v in Counter(z["tipo"] for z in zones).items()},
                 "ns_groups": len(nsg)}
    return r


# ---------------- search (heredado de ib_search.py) ----------------

@dataclass
class Hit:
    category: str
    objtype: str
    name: str
    value: str
    view: str = ""
    details: dict = field(default_factory=dict)
    ref: str = ""


def _ips_of_host(obj: dict) -> list[str]:
    ips = [a.get("ipv4addr") for a in obj.get("ipv4addrs", []) if a.get("ipv4addr")]
    ips += [a.get("ipv6addr") for a in obj.get("ipv6addrs", []) if a.get("ipv6addr")]
    return ips


class Searcher:
    def __init__(self, c: Collector):
        self.c = c
        self.hits: list[Hit] = []
        self._seen: set[str] = set()
        self.query_norm = ""

    def _q(self, objtype, params, fields=None):
        return self.c.q(objtype, params, fields, limit=1000)

    def _add(self, h: Hit):
        key = h.ref or f"{h.objtype}|{h.name}|{h.value}|{h.view}"
        sig = f"{h.objtype}|{h.name}|{h.value}|{h.view}"  # mismo objeto vía 'search'
        if key not in self._seen and sig not in self._seen:
            self._seen.update((key, sig))
            self.hits.append(h)

    def _dns(self, objtype, o, value):
        self._add(Hit("DNS", objtype, o.get("name", ""), value, o.get("view", ""),
                      _clean(o), o.get("_ref", "")))

    def by_fqdn(self, fqdn: str) -> set[str]:
        fqdn = fqdn.rstrip(".").lower()
        d = self.c.dnsp
        ips: set[str] = set()
        for o in self._q("record:a", d({"name": fqdn})):
            ips.add(o.get("ipv4addr", "")); self._dns("record:a", o, o.get("ipv4addr", ""))
        for o in self._q("record:aaaa", d({"name": fqdn})):
            ips.add(o.get("ipv6addr", "")); self._dns("record:aaaa", o, o.get("ipv6addr", ""))
        for o in self._q("record:host", d({"name": fqdn}), ["aliases", "configure_for_dns",
                                                             "comment"]):
            hips = _ips_of_host(o); ips.update(hips)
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
            self._add(Hit("DNS", "zone_auth", o.get("fqdn", ""), "zona autoritativa",
                          o.get("view", ""), _clean(o), o.get("_ref", "")))
        short = re.escape(fqdn.split(".")[0])
        for o in self._q("lease", self.c.netp({"client_hostname~": f"^{short}"}),
                         ["client_hostname", "hardware", "binding_state", "starts", "ends"]):
            self._add(self._lease_hit(o))
        ips.discard("")
        return ips

    def by_ip(self, ip: str):
        d, n = self.c.dnsp, self.c.netp
        if ipaddress.ip_address(ip).version == 4:
            for o in self._q("ipv4address", n({"ip_address": ip}),
                             ["names", "status", "types", "usage", "mac_address",
                              "lease_state", "network", "is_conflict", "conflict_types",
                              "extattrs"]):
                self._add(self._ipam_hit(o, "ipv4address"))
            for o in self._q("record:a", d({"ipv4addr": ip})):
                self._dns("record:a", o, o.get("ipv4addr", ""))
            for o in self._q("record:host", d({"ipv4addr": ip})):
                self._dns("record:host", o, ", ".join(_ips_of_host(o)))
            for o in self._q("record:ptr", d({"ipv4addr": ip})):
                self._dns("record:ptr", o, f"{ip} -> {o.get('ptrdname', '')}")
            for o in self._q("fixedaddress", n({"ipv4addr": ip}), ["name", "comment"]):
                self._add(Hit("DHCP", "fixedaddress", o.get("name", ""),
                              f"{o.get('ipv4addr')} mac={o.get('mac', '')}",
                              o.get("network_view", ""), _clean(o), o.get("_ref", "")))
            for o in self._q("lease", n({"address": ip}),
                             ["client_hostname", "hardware", "binding_state", "starts", "ends"]):
                self._add(self._lease_hit(o))
            for o in self._q("network", n({"contains_address": ip}), ["comment", "extattrs"]):
                self._add(Hit("IPAM", "network", o.get("network", ""), o.get("comment", ""),
                              o.get("network_view", ""), _clean(o), o.get("_ref", "")))
        else:
            for o in self._q("ipv6address", n({"ip_address": ip}),
                             ["names", "status", "types", "usage", "duid", "network",
                              "is_conflict"]):
                self._add(self._ipam_hit(o, "ipv6address"))
            for o in self._q("record:aaaa", d({"ipv6addr": ip})):
                self._dns("record:aaaa", o, o.get("ipv6addr", ""))
            for o in self._q("record:host", d({"ipv6addr": ip})):
                self._dns("record:host", o, ", ".join(_ips_of_host(o)))
            for o in self._q("record:ptr", d({"ipv6addr": ip})):
                self._dns("record:ptr", o, f"{ip} -> {o.get('ptrdname', '')}")
            for o in self._q("ipv6network", n({"contains_address": ip}), ["comment"]):
                self._add(Hit("IPAM", "ipv6network", o.get("network", ""),
                              o.get("comment", ""), o.get("network_view", ""),
                              _clean(o), o.get("_ref", "")))

    @staticmethod
    def _ipam_hit(o, objtype):
        types = ",".join(o.get("types", []))
        value = f"{o.get('status', '')} [{types}]" if types else o.get("status", "")
        if o.get("is_conflict"):
            value += " CONFLICTO"
        return Hit("IPAM", objtype, ", ".join(o.get("names", [])) or o.get("ip_address", ""),
                   f"{o.get('ip_address', '')} {value}".strip(), o.get("network_view", ""),
                   _clean(o), o.get("_ref", ""))

    @staticmethod
    def _lease_hit(o):
        return Hit("DHCP", "lease", o.get("client_hostname", ""),
                   f"{o.get('address', '')} mac={o.get('hardware', '')} "
                   f"{o.get('binding_state', '')}".strip(),
                   o.get("network_view", ""), _clean(o), o.get("_ref", ""))

    def global_search(self, text: str, regex: bool = False):
        key = "search_string~" if regex else "search_string"
        for o in self._q("search", {key: text}):
            ref = o.get("_ref", "")
            ot = objtype_from_ref(ref)
            name = _first(o, "name", "fqdn", "network", "ip_address", "client_hostname",
                          default=ref.split(":", 1)[-1])
            value = _first(o, "ipv4addr", "ipv6addr", "canonical", "ptrdname",
                           "address", "mac", "comment")
            if isinstance(value, list):
                value = ", ".join(map(str, value))
            if ot == "record:host":
                value = ", ".join(_ips_of_host(o))
            self._add(Hit("SEARCH", ot, str(name), str(value),
                          _first(o, "view", "network_view"), _clean(o), ref))

    # ---- Por MAC ----
    def by_mac(self, mac: str) -> set[str]:
        """Busca una MAC completa en DHCP e IPAM. Devuelve las IPs encontradas."""
        n, ips = self.c.netp, set()
        for o in self._q("fixedaddress", n({"mac": mac}), ["name", "comment", "disable"]):
            ips.add(o.get("ipv4addr", ""))
            self._add(Hit("DHCP", "fixedaddress", o.get("name", ""),
                          f"{o.get('ipv4addr', '')} mac={o.get('mac', '')}",
                          o.get("network_view", ""), _clean(o), o.get("_ref", "")))
        for o in self._q("lease", n({"hardware": mac}),
                         ["client_hostname", "hardware", "binding_state", "starts", "ends"]):
            ips.add(o.get("address", ""))
            self._add(self._lease_hit(o))
        for o in self._q("ipv4address", n({"mac_address": mac}),
                         ["names", "status", "types", "usage", "mac_address", "network",
                          "is_conflict", "conflict_types", "lease_state"]):
            ips.add(o.get("ip_address", ""))
            self._add(self._ipam_hit(o, "ipv4address"))
        for o in self._q("record:host", self.c.dnsp({"mac": mac}), ["comment"]):
            hips = [a.get("ipv4addr") for a in o.get("ipv4addrs", [])
                    if (a.get("mac") or "").lower() == mac] or _ips_of_host(o)
            ips.update(hips)
            self._dns("record:host", o, ", ".join(hips) + f" mac={mac}")
        for o in self._q("macfilteraddress", {"mac": mac},
                         ["filter", "username", "comment", "never_expires", "expiration_time"]):
            self._add(Hit("DHCP", "macfilteraddress", o.get("filter", ""),
                          f"mac={o.get('mac', '')} {o.get('username', '')}".strip(),
                          "", _clean(o), o.get("_ref", "")))
        ips.discard("")
        return ips

    def by_mac_prefix(self, rx: str):
        """MAC parcial (p. ej. OUI 00:50:56): regex en fixed addresses y leases."""
        n = self.c.netp
        for o in self._q("fixedaddress", n({"mac~": rx}), ["name", "comment"]):
            self._add(Hit("DHCP", "fixedaddress", o.get("name", ""),
                          f"{o.get('ipv4addr', '')} mac={o.get('mac', '')}",
                          o.get("network_view", ""), _clean(o), o.get("_ref", "")))
        for o in self._q("lease", n({"hardware~": rx}),
                         ["client_hostname", "hardware", "binding_state", "starts", "ends"]):
            self._add(self._lease_hit(o))
        for o in self._q("macfilteraddress", {"mac~": rx}, ["filter", "username", "comment"]):
            self._add(Hit("DHCP", "macfilteraddress", o.get("filter", ""),
                          f"mac={o.get('mac', '')} {o.get('username', '')}".strip(),
                          "", _clean(o), o.get("_ref", "")))

    def run(self, query: str, use_global: bool, regex: bool,
            follow_ips: bool = True) -> str:
        q = query.strip()
        mac = None if regex else normalize_mac(q)
        prefix = None if regex or mac else mac_prefix_regex(q)
        if mac:
            kind = "mac"
            self.query_norm = mac
            ips = self.by_mac(mac)
            if follow_ips:  # nombres DNS, red y demás de cada IP que tuvo esa MAC
                for ip in sorted(ips):
                    self.by_ip(ip)
        elif prefix:
            kind = "mac_prefix"
            self.by_mac_prefix(prefix)
        else:
            try:
                ipaddress.ip_address(q)
                kind = "ip"
            except ValueError:
                kind = "fqdn" if "." in q and not regex else "text"
        if kind == "ip":
            self.by_ip(q)
        elif kind == "fqdn":
            for ip in sorted(self.by_fqdn(q)):
                self.by_ip(ip)
        if use_global or kind == "text":
            self.global_search(mac or q, regex=regex)
        return kind


def normalize_mac(text: str) -> str | None:
    """Acepta aa:bb:cc:dd:ee:ff, AA-BB-CC-DD-EE-FF, aabb.ccdd.eeff (Cisco),
    aabbccddeeff y aa:b:c... (ceros omitidos). Devuelve 'aa:bb:cc:dd:ee:ff'."""
    t = text.strip().lower()
    if re.fullmatch(r"[0-9a-f]{1,2}([:-][0-9a-f]{1,2}){5}", t):
        parts = re.split(r"[:-]", t)
        return ":".join(x.zfill(2) for x in parts)
    if re.fullmatch(r"[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}", t) or \
            re.fullmatch(r"[0-9a-f]{12}", t):
        h = t.replace(".", "")
        return ":".join(h[i:i + 2] for i in range(0, 12, 2))
    return None


def mac_prefix_regex(text: str) -> str | None:
    """MAC parcial de 3 a 5 octetos con ':' o '-' (p. ej. un OUI) -> regex '^00:50:56'."""
    t = text.strip().lower()
    if re.fullmatch(r"[0-9a-f]{2}([:-][0-9a-f]{2}){2,4}[:-]?", t):
        return "^" + re.sub(r"-", ":", t).rstrip(":")
    return None


SEARCH_ORDER = {"DNS": 0, "IPAM": 1, "DHCP": 2, "SEARCH": 3}


# Nombres como los muestra el Global Search del Grid Manager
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

# Orden de preferencia cuando varios campos coinciden
MATCH_PRIORITY = ["name", "fqdn", "ipv4addr", "ipv6addr", "ip_address", "address", "mac",
                  "mac_address", "hardware", "network", "canonical", "ptrdname",
                  "client_hostname", "aliases", "names", "mail_exchanger", "target",
                  "text", "comment"]

DATE_FIELDS = ["ends", "starts", "expiration_time", "tstp", "cltt", "last_queried"]


def _flatten(obj, path=""):
    """Recorre el objeto y devuelve (ruta, valor) de cada hoja escalar."""
    if isinstance(obj, dict):
        if set(obj) <= {"value", "inheritance_source", "descendants_action"} and "value" in obj:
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
    """Qué campo del objeto coincide con la consulta y con qué valor."""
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
        if mac and leaf in ("mac", "mac_address", "hardware"):
            ok_exact = normalize_mac(sv) == mac
            ok_part = False
        elif kind == "mac_prefix" and leaf in ("mac", "mac_address", "hardware"):
            ok_exact, ok_part = False, lv.startswith(q.replace("-", ":"))
        elif rx is not None:
            ok_exact, ok_part = False, bool(rx.search(sv))
        else:
            ok_exact = lv == q
            ok_part = (not ok_exact) and q in lv
            if kind == "fqdn" and not ok_exact and leaf == "client_hostname":
                ok_part = lv == q.split(".")[0] or lv.startswith(q.split(".")[0])
        if ok_exact:
            exact.append((path, sv))
        elif ok_part:
            partial.append((path, sv))

    def best(lst):
        def rank(item):
            leaf = item[0].split(".")[-1]
            return MATCH_PRIORITY.index(leaf) if leaf in MATCH_PRIORITY else 99
        return sorted(lst, key=rank)[0]

    for lst in (exact, partial):
        if lst:
            path, sv = best(lst)
            return _field_label(path), sv
    return "", ""


def _fmt_date(v) -> str:
    try:
        return datetime.fromtimestamp(int(v)).strftime("%Y-%m-%d %H:%M")
    except (TypeError, ValueError, OverflowError, OSError):
        return str(v)


def ip_or_date(h: "Hit") -> str:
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


def related_reason(h: "Hit", kind: str) -> tuple[str, str]:
    """Para objetos que salieron siguiendo una IP y no coinciden por texto."""
    if h.objtype in ("network", "ipv6network"):
        return "Contiene la IP", h.name
    return "Relacionado", h.value


SEARCH_COLS_GUI = ["name", "type", "matched_property", "matched_value", "ip_address_date",
                   "comment", "view"]
SEARCH_HEAD_GUI = {"name": "Name", "type": "Type", "matched_property": "Matched property",
                   "matched_value": "Matched Value", "ip_address_date": "IP Address / Date",
                   "comment": "Comment", "view": "View"}


def cmd_search(c: Collector, args) -> Result:
    s = Searcher(c)
    kind = s.run(args.query, args.use_global, args.regex,
                 follow_ips=not getattr(args, "no_follow", False))
    hits = sorted(s.hits, key=lambda h: (SEARCH_ORDER.get(h.category, 9), h.objtype, h.name))
    r = Result("search")
    r.summary = {"query": args.query, "query_type": kind, "total": len(hits),
                 **({"mac_normalizada": s.query_norm} if kind == "mac" else {}),
                 **{k: v for k, v in Counter(h.category for h in hits).items()}}
    enriched = []
    for h in hits:
        prop, val = match_property(h.details, args.query, kind, args.regex, s.query_norm)
        if not prop:
            prop, val = related_reason(h, kind)
        enriched.append({
            "name": h.name,
            "type": GUI_TYPES.get(h.objtype, h.objtype),
            "matched_property": prop,
            "matched_value": val,
            "ip_address_date": ip_or_date(h),
            "comment": h.details.get("comment", ""),
            "view": h.view,
            "category": h.category,
            "objtype": h.objtype,
            "value": h.value,
        })
    title = f"Resultados para {args.query}"
    if getattr(args, "layout", "gui") == "classic":
        rows = [{"categoria": e["category"], "tipo": e["objtype"], "nombre": e["name"],
                 "valor": e["value"], "vista": e["view"]} for e in enriched]
        r.add("results", ["categoria", "tipo", "nombre", "valor", "vista"], rows, title)
    else:
        r.add("results", SEARCH_COLS_GUI, enriched, title)
        r.sections[-1].headers = SEARCH_HEAD_GUI
    full = []
    for h, e in zip(hits, enriched):
        d = asdict(h)
        d.update({k: e[k] for k in ("type", "matched_property", "matched_value",
                                    "ip_address_date", "comment")})
        full.append(d)
    r.summary["_hits"] = full  # detalle completo para JSON
    return r


# ---------------- audit ----------------

def run_checks(c: Collector, warn: float, crit: float, deep: bool = False,
               deep_max: int = 200) -> list[Finding]:
    F: list[Finding] = []

    # Miembros y servicios
    for m in c.members():
        hn = m.get("host_name", "")
        node, bad = _node_status(m)
        if any(s in node for s in ("FAILED", "OFFLINE")):
            F.append(Finding("CRIT", "Miembro caído", hn, f"NODE_STATUS={node}"))
        elif "WARNING" in node:
            F.append(Finding("WARN", "Miembro con alertas", hn, f"NODE_STATUS={node}"))
        for b in bad:
            sev = "CRIT" if "FAILED" in b or "OFFLINE" in b else "WARN"
            F.append(Finding(sev, "Servicio con problema", hn, b))

    # Utilización de redes
    for n in c.networks():
        u = util_pct(n.get("utilization"))
        net, nv = n.get("network", ""), n.get("network_view", "")
        if u is not None and u >= crit:
            F.append(Finding("CRIT", "Red casi llena", net, f"utilización {u}%", nv))
        elif u is not None and u >= warn:
            F.append(Finding("WARN", "Red con utilización alta", net, f"utilización {u}%", nv))
        elif u == 0 and not n.get("disable"):
            F.append(Finding("INFO", "Red sin uso (0%)", net,
                             "posible red huérfana; verificar con discovery", nv))
        if n.get("disable"):
            F.append(Finding("INFO", "Red deshabilitada", net, n.get("comment", ""), nv))
        if not n.get("comment") and not n.get("extattrs"):
            F.append(Finding("INFO", "Red sin comentario ni EA", net,
                             "dificulta saber dueño/sitio", nv))

    for n in c.containers():
        u = util_pct(n.get("utilization"))
        if u is not None and u >= crit:
            F.append(Finding("WARN", "Contenedor casi lleno", n.get("network", ""),
                             f"utilización {u}%", n.get("network_view", "")))

    # Rangos DHCP
    fo_names = {f.get("name") for f in c.failovers()}
    for rg in c.ranges():
        rr = _range_row(rg)
        u = rr["util_%"]
        if u is not None and u >= crit:
            F.append(Finding("CRIT", "Rango DHCP casi agotado", rr["rango"],
                             f"utilización {u}%", rr["network_view"]))
        elif u is not None and u >= warn:
            F.append(Finding("WARN", "Rango DHCP con utilización alta", rr["rango"],
                             f"utilización {u}%", rr["network_view"]))
        srv = rg.get("server_association_type", "")
        if not rg.get("disable") and srv in ("NONE", "") and not rg.get("member") \
                and not rg.get("failover_association") and not rg.get("ms_server"):
            F.append(Finding("WARN", "Rango sin servidor DHCP", rr["rango"],
                             "no lo sirve ningún miembro", rr["network_view"]))
        if srv == "FAILOVER" and fo_names and rg.get("failover_association") not in fo_names:
            F.append(Finding("WARN", "Failover inexistente", rr["rango"],
                             f"asociación {rg.get('failover_association')}",
                             rr["network_view"]))
        if rg.get("disable"):
            F.append(Finding("INFO", "Rango deshabilitado", rr["rango"], rr["comment"],
                             rr["network_view"]))

    # Rangos que no caen dentro de su red / redes DHCP sin rangos
    nets_with_ranges = {rg.get("network") for rg in c.ranges()}
    for n in c.networks():
        if n.get("members") and n.get("network") not in nets_with_ranges:
            F.append(Finding("INFO", "Red DHCP sin rangos", n.get("network", ""),
                             "tiene miembro DHCP pero ningún rango (¿solo fixed?)",
                             n.get("network_view", "")))

    # Fixed addresses duplicadas por MAC
    macs = defaultdict(list)
    for f in c.fixed_addresses():
        mac = (f.get("mac") or "").lower()
        if mac and mac != "00:00:00:00:00:00" and f.get("match_client", "MAC_ADDRESS") \
                == "MAC_ADDRESS":
            macs[(f.get("network_view", ""), mac)].append(f.get("ipv4addr", ""))
    for (nv, mac), ips in macs.items():
        if len(ips) > 1:
            F.append(Finding("WARN", "MAC repetida en fixed addresses", mac,
                             ", ".join(ips), nv))

    # DNS
    for z in _all_zones(c):
        raw = z["_raw"]
        if z["disable"]:
            F.append(Finding("INFO", "Zona deshabilitada", z["fqdn"], z["tipo"], z["view"]))
        if z["tipo"] == "authoritative" and not z["servidores"] and not z["disable"]:
            F.append(Finding("WARN", "Zona sin servidores asignados", z["fqdn"],
                             "ni primario ni NS group: no se publica", z["view"]))
        if z["tipo"] == "authoritative" and raw.get("grid_primary") and \
                not raw.get("grid_secondaries") and not raw.get("external_secondaries") \
                and not z["ns_group"]:
            F.append(Finding("INFO", "Zona sin secundarios", z["fqdn"],
                             "un solo servidor autoritativo", z["view"]))
        if z["tipo"] == "authoritative" and raw.get("locked"):
            F.append(Finding("INFO", "Zona bloqueada", z["fqdn"], "locked=true", z["view"]))
        if z["tipo"] == "forward" and not raw.get("forward_to"):
            F.append(Finding("WARN", "Forward zone sin forwarders", z["fqdn"], "", z["view"]))

    # Vistas DNS sin zonas
    zv = Counter(z["view"] for z in _all_zones(c))
    for v in c.dns_views():
        if not zv.get(v.get("name")) and not c.view:
            F.append(Finding("INFO", "Vista DNS sin zonas", v.get("name", ""), ""))

    # Profundo: conflictos IP por red (costoso)
    if deep:
        nets = [n for n in c.networks() if not n.get("disable")][:deep_max]
        for n in nets:
            for a in c.q("ipv4address", {"network": n.get("network"),
                                         "network_view": n.get("network_view", "default"),
                                         "is_conflict": "true"},
                         ["names", "conflict_types", "mac_address"], optional=True):
                F.append(Finding("WARN", "Conflicto IP", a.get("ip_address", ""),
                                 ",".join(a.get("conflict_types", [])) + " " +
                                 ", ".join(a.get("names", [])), n.get("network_view", "")))
    sev_order = {"CRIT": 0, "WARN": 1, "INFO": 2}
    F.sort(key=lambda f: (sev_order.get(f.severity, 9), f.check, f.obj))
    return F


FINDING_COLS = ["severity", "check", "obj", "view", "detail"]


def cmd_audit(c: Collector, args) -> Result:
    r = Result("audit")
    r.findings = run_checks(c, args.warn, args.crit, args.deep, args.deep_max)
    if args.min_severity:
        keep = {"CRIT": {"CRIT"}, "WARN": {"CRIT", "WARN"},
                "INFO": {"CRIT", "WARN", "INFO"}}[args.min_severity]
        r.findings = [f for f in r.findings if f.severity in keep]
    r.add("findings", FINDING_COLS, [asdict(f) for f in r.findings], "Hallazgos")
    cnt = Counter(f.severity for f in r.findings)
    r.summary = {"CRIT": cnt.get("CRIT", 0), "WARN": cnt.get("WARN", 0),
                 "INFO": cnt.get("INFO", 0)}
    byc = Counter((f.severity, f.check) for f in r.findings)
    r.add("findings_summary", ["severity", "check", "total"],
          [{"severity": k[0], "check": k[1], "total": v} for k, v in
           sorted(byc.items(), key=lambda x: ({"CRIT": 0, "WARN": 1, "INFO": 2}[x[0][0]],
                                              -x[1]))], "Resumen por tipo de hallazgo")
    return r


# ---------------- report ----------------

def cmd_report(c: Collector, args) -> Result:
    ns = argparse.Namespace(depth=0, no_ranges=False, max_zones=0, no_containers=False,
                            min_util=None, filter=None, fixed=True, leases=args.leases,
                            lease_limit=args.lease_limit, count_records=False,
                            zone=None, view=args.view, warn=args.warn, crit=args.crit,
                            deep=args.deep, deep_max=args.deep_max, min_severity=None)
    parts = {"info": cmd_info(c, ns), "structure": cmd_structure(c, ns),
             "ipam": cmd_ipam(c, ns), "dhcp": cmd_dhcp(c, ns), "dns": cmd_dns(c, ns),
             "audit": cmd_audit(c, ns)}
    r = Result("report")
    r.tree = parts["structure"].tree
    r.findings = parts["audit"].findings
    seen = set()
    for p in ("info", "ipam", "dhcp", "dns", "audit"):
        for s in parts[p].sections:
            if s.name in seen:
                continue
            seen.add(s.name)
            r.sections.append(s)
    r.summary = {"estructura": parts["structure"].summary, "hallazgos": parts["audit"].summary,
                 "wapi_version": c.w.version, "grid": parts["info"].summary.get("grid")}
    os.makedirs(args.out, exist_ok=True)
    meta = make_meta(c, "report")
    with open(os.path.join(args.out, "infoblox_audit.json"), "w", encoding="utf-8") as f:
        json.dump(result_to_json(r, meta), f, indent=2, ensure_ascii=False, default=str)
    with open(os.path.join(args.out, "estructura.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(r.tree) + "\n")
    write_csvs(r, args.out)
    with open(os.path.join(args.out, "reporte.html"), "w", encoding="utf-8") as f:
        f.write(render_html(r, meta))
    print(f"Reporte escrito en {os.path.abspath(args.out)}/ "
          "(reporte.html, infoblox_audit.json, estructura.txt, *.csv)", file=sys.stderr)
    return r


# ==========================================================================
# Salida: tabla, JSON, CSV, HTML
# ==========================================================================

def _cell(v) -> str:
    if v is None:
        return ""
    if isinstance(v, bool):
        return "sí" if v else "no"
    if isinstance(v, (list, dict)):
        return json.dumps(v, ensure_ascii=False)
    return str(v)


def print_table(sec: Section, width: int = 50):
    print(f"\n== {sec.title} ({len(sec.rows)}) ==")
    if not sec.rows:
        print("  (sin datos)")
        return

    def cut(s):
        return s if len(s) <= width else s[: width - 1] + "…"

    rows = [[cut(_cell(r.get(col))) for col in sec.columns] for r in sec.rows]
    heads = [sec.headers.get(col, col.upper()) for col in sec.columns]
    w = [max(len(heads[i]), *(len(r[i]) for r in rows)) for i in range(len(sec.columns))]
    print("  ".join(h.ljust(w[i]) for i, h in enumerate(heads)))
    print("  ".join("-" * x for x in w))
    for r in rows:
        print("  ".join(c.ljust(w[i]) for i, c in enumerate(r)).rstrip())


def make_meta(c: Collector, command: str) -> dict:
    return {"tool": f"infoblox_audit {__version__}", "command": command,
            "grid_host": c.w.base.split("/wapi")[0], "wapi_version": c.w.version,
            "dns_view": c.view, "network_view": c.network_view, "timestamp": now_iso(),
            "errors": c.errors,
            "campos_no_soportados": {k: sorted(v) for k, v in c.w.dropped_fields.items()}}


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
            wr.writerow([s.headers.get(c, c) for c in s.columns])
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
    out = ["<!DOCTYPE html><html lang='es'><head><meta charset='utf-8'>",
           "<title>infoblox_audit</title>", f"<style>{HTML_CSS}</style></head><body>",
           "<h1>Auditoría Infoblox</h1>",
           f"<div class='meta'>Grid: {e(str(meta['grid_host']))} · WAPI v{e(str(meta['wapi_version']))}"
           f" · {e(meta['timestamp'])} · {e(meta['tool'])}</div>"]
    est = r.summary.get("estructura", {})
    hal = r.summary.get("hallazgos", {})
    out.append("<div class='cards'>")
    for k, v in list(est.items()) + [("hallazgos CRIT", hal.get("CRIT", 0)),
                                     ("hallazgos WARN", hal.get("WARN", 0)),
                                     ("hallazgos INFO", hal.get("INFO", 0))]:
        out.append(f"<div class='card'><b>{e(str(v))}</b><span>{e(k.replace('_', ' '))}</span></div>")
    out.append("</div>")

    def table(sec: Section):
        out.append(f"<h2>{e(sec.title)} ({len(sec.rows)})</h2>")
        if not sec.rows:
            out.append("<p class='meta'>Sin datos.</p>")
            return
        out.append("<input class='f' placeholder='Filtrar…'><table><thead><tr>")
        out.extend(f"<th>{e(sec.headers.get(c, c))}</th>" for c in sec.columns)
        out.append("</tr></thead><tbody>")
        for row in sec.rows:
            out.append("<tr>")
            for c in sec.columns:
                v = _cell(row.get(c))
                if c == "severity":
                    out.append(f"<td><span class='{e(v)}'>{e(v)}</span></td>")
                else:
                    out.append(f"<td>{e(v)}</td>")
            out.append("</tr>")
        out.append("</tbody></table>")

    order = ["findings_summary", "findings"]
    for name in order:
        for s in r.sections:
            if s.name == name:
                table(s)
    out.append("<h2>Estructura</h2><pre>" + e("\n".join(r.tree)) + "</pre>")
    for s in r.sections:
        if s.name not in order:
            table(s)
    if meta.get("errors") or meta.get("campos_no_soportados"):
        out.append("<h2>Avisos de la consulta</h2><details><summary>"
                   f"{len(meta.get('errors', []))} consulta(s) con error</summary><pre>"
                   + e("\n".join(meta.get("errors", []))) + "</pre></details>")
        if meta.get("campos_no_soportados"):
            out.append("<details><summary>Campos no soportados por esta versión WAPI"
                       "</summary><pre>" + e(json.dumps(meta["campos_no_soportados"],
                                                        indent=2)) + "</pre></details>")
    out.append(f"<script>{HTML_JS}</script></body></html>")
    return "\n".join(out)


def emit(r: Result, c: Collector, args):
    meta = make_meta(c, r.command)
    if args.command == "report":
        print_summary(r, c)
        return
    if args.format == "json":
        data = json.dumps(result_to_json(r, meta), indent=2, ensure_ascii=False, default=str)
        if args.output and args.output != "-":
            if os.path.dirname(args.output):
                os.makedirs(os.path.dirname(args.output), exist_ok=True)
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(data)
            print(f"JSON guardado en {args.output}", file=sys.stderr)
        else:
            print(data)
        return
    if args.format == "csv":
        outdir = args.output or f"infoblox_audit_{r.command}"
        write_csvs(r, outdir, prefix=f"{r.command}_")
        print(f"CSV guardados en {outdir}/", file=sys.stderr)
        return
    # tabla
    print(f"infoblox_audit · {r.command} · {meta['grid_host']} · WAPI v{meta['wapi_version']}")
    if r.tree:
        print()
        print("\n".join(r.tree))
        if not args.tables:
            print_summary(r, c, header=False)
            return
    for s in r.sections:
        print_table(s, args.width)
    print_summary(r, c)
    if getattr(args, "details", False) and "_hits" in r.summary:
        for h in r.summary["_hits"]:
            print(f"\n[{h['objtype']}] {h['name']}")
            print(json.dumps(h["details"], indent=2, ensure_ascii=False))


def print_summary(r: Result, c: Collector, header=True):
    summ = {k: v for k, v in r.summary.items() if not k.startswith("_")}
    if summ:
        print("\nResumen: " + "  ".join(
            f"{k}={json.dumps(v, ensure_ascii=False) if isinstance(v, (dict, list)) else v}"
            for k, v in summ.items()))
    if c.errors:
        print(f"{len(c.errors)} consulta(s) con error (usa -v para verlas).", file=sys.stderr)
        if c.verbose:
            for e in c.errors:
                print(f"  - {e}", file=sys.stderr)


# ==========================================================================
# CLI
# ==========================================================================

def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    g = common.add_argument_group("conexión")
    g.add_argument("--host", help="Grid Master (ej. gm.empresa.local)")
    g.add_argument("--user", help="Usuario WAPI (se recomienda uno de solo lectura)")
    g.add_argument("--wapi-version",
                   help="Versión WAPI, ej. 2.12, o 'auto' (por defecto: la más alta del Grid)")
    g.add_argument("--config", help="Archivo INI (por defecto ~/.infoblox.ini)")
    g.add_argument("--insecure", action="store_true",
                   help="No verificar el certificado TLS (solo laboratorio)")
    g.add_argument("--timeout", type=int, help=f"Timeout HTTP en s (def. {DEFAULT_TIMEOUT})")
    o = common.add_argument_group("filtros y salida")
    o.add_argument("--view", help="Vista DNS (por defecto: todas)")
    o.add_argument("--network-view", help="Network view (por defecto: todas)")
    o.add_argument("--format", choices=["table", "json", "csv"], default="table")
    o.add_argument("-o", "--output", help="Archivo JSON o carpeta CSV ('-' = stdout)")
    o.add_argument("--limit", type=int, default=DEFAULT_LIMIT,
                   help=f"Máximo de objetos por tipo (def. {DEFAULT_LIMIT})")
    o.add_argument("--width", type=int, default=50, help="Ancho máximo de columna en tabla")
    o.add_argument("-v", "--verbose", action="store_true", help="Muestra detalle de WAPI")

    ap = argparse.ArgumentParser(
        prog="infoblox_audit",
        description="Auditoría de solo lectura de Infoblox (IPAM, DHCP, DNS) vía WAPI.")
    ap.add_argument("--version", action="version", version=f"infoblox_audit {__version__}")
    sub = ap.add_subparsers(dest="command", required=True, metavar="COMANDO")

    sub.add_parser("info", parents=[common], help="Versión WAPI, Grid y miembros")

    p = sub.add_parser("structure", parents=[common], help="Árbol completo del Grid")
    p.add_argument("--depth", type=int, default=0,
                   help="Niveles de contenedores a mostrar (0 = todos)")
    p.add_argument("--no-ranges", action="store_true", help="No mostrar rangos en el árbol")
    p.add_argument("--max-zones", type=int, default=50,
                   help="Zonas a listar por tipo y vista (0 = todas; def. 50)")
    p.add_argument("--tables", action="store_true", help="Además imprime las tablas")

    p = sub.add_parser("ipam", parents=[common], help="Redes y contenedores")
    p.add_argument("--min-util", type=float, help="Solo con utilización >= N %%")
    p.add_argument("--filter", help="Regex sobre cualquier columna (red, comentario, EA…)")
    p.add_argument("--no-containers", action="store_true", help="Solo redes")

    p = sub.add_parser("dhcp", parents=[common], help="Rangos, failover, fixed, leases")
    p.add_argument("--min-util", type=float, help="Solo rangos con utilización >= N %%")
    p.add_argument("--fixed", action="store_true", help="Lista todas las fixed addresses")
    p.add_argument("--leases", action="store_true", help="Resumen de leases por red y estado")
    p.add_argument("--lease-limit", type=int, default=50000)

    p = sub.add_parser("dns", parents=[common], help="Vistas, zonas, NS groups, registros")
    p.add_argument("--filter", help="Regex sobre el nombre de zona")
    p.add_argument("--zone", help="Lista los registros de esta zona (allrecords)")
    p.add_argument("--count-records", action="store_true",
                   help="Cuenta registros por zona autoritativa (lento en grids grandes)")

    p = sub.add_parser("search", parents=[common], help="Búsqueda por FQDN, IP, MAC o texto")
    p.add_argument("query", help="FQDN, IP (v4/v6), MAC (aa:bb:cc:dd:ee:ff, "
                   "aa-bb-..., aabb.ccdd.eeff), OUI parcial (00:50:56) o texto libre")
    p.add_argument("--no-follow", action="store_true",
                   help="Con MAC: no seguir las IPs encontradas (DNS, red, PTR)")
    p.add_argument("--global", dest="use_global", action="store_true",
                   help="Además usa el objeto 'search' de WAPI (Global Search del GUI)")
    p.add_argument("--regex", action="store_true", help="Consulta como regex (con search)")
    p.add_argument("--details", action="store_true", help="Campos completos de cada objeto")
    p.add_argument("--layout", choices=["gui", "classic"], default="gui",
                   help="gui (def.): columnas del Global Search del Grid Manager; "
                        "classic: categoría/tipo/nombre/valor/vista")

    def audit_opts(p):
        p.add_argument("--warn", type=float, default=80.0, help="Umbral WARN de utilización %%")
        p.add_argument("--crit", type=float, default=90.0, help="Umbral CRIT de utilización %%")
        p.add_argument("--deep", action="store_true",
                       help="Busca conflictos IP red por red (lento)")
        p.add_argument("--deep-max", type=int, default=200, help="Redes a revisar con --deep")

    p = sub.add_parser("audit", parents=[common], help="Hallazgos de auditoría")
    audit_opts(p)
    p.add_argument("--min-severity", choices=["CRIT", "WARN", "INFO"],
                   help="Muestra solo esta severidad o mayor")

    p = sub.add_parser("report", parents=[common], help="Reporte completo HTML/JSON/CSV")
    audit_opts(p)
    p.add_argument("--out", default=f"infoblox_audit_{datetime.now():%Y%m%d_%H%M}",
                   help="Carpeta de salida")
    p.add_argument("--leases", action="store_true", help="Incluye resumen de leases")
    p.add_argument("--lease-limit", type=int, default=50000)
    return ap


COMMANDS = {"info": cmd_info, "structure": cmd_structure, "ipam": cmd_ipam,
            "dhcp": cmd_dhcp, "dns": cmd_dns, "search": cmd_search,
            "audit": cmd_audit, "report": cmd_report}


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    cfg = load_config(args)
    w = Wapi(cfg["host"], cfg["user"], cfg["password"], cfg["version"], cfg["verify"],
             cfg["timeout"], verbose=args.verbose)
    try:
        w.negotiate()
        c = Collector(w, view=args.view, network_view=args.network_view,
                      limit=args.limit, verbose=args.verbose)
        r = COMMANDS[args.command](c, args)
    except requests.exceptions.SSLError as e:
        sys.exit(f"Error TLS: {e}\nUsa INFOBLOX_CA_BUNDLE con el certificado del Grid, "
                 "o --insecure solo en laboratorio.")
    except requests.exceptions.ConnectionError as e:
        sys.exit(f"No se pudo conectar a {cfg['host']}: {e}")
    except WapiError as e:
        if e.status == 401:
            sys.exit("Autenticación fallida (401). Revisa usuario y contraseña.")
        raise
    except KeyboardInterrupt:
        return 130
    emit(r, c, args)
    return 0


def cli() -> None:
    """Punto de entrada del comando `infoblox_audit` (instalado con pip)."""
    try:
        sys.exit(main())
    except BrokenPipeError:  # p. ej. al cortar la salida con | head
        sys.stderr.close()
        sys.exit(0)


if __name__ == "__main__":
    cli()
