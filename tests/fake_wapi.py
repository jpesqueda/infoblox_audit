"""A small in-memory Infoblox Grid that answers WAPI GET requests.

It follows the WAPI rules that broke the search mode before 1.0.3, as the
WAPI documentation describes them:

* No ``_max_results`` means -1000. A NEGATIVE value makes the query fail with
  HTTP 400 when there are more objects; a POSITIVE value truncates.
* ``_paging=1`` needs ``_return_as_object=1`` and ``_max_results``; the pages
  are fetched with ``_page_id``. The ``search`` object refuses paging.
* ``field~=`` is a case-sensitive, unanchored regex; ``field~:=`` adds case
  insensitivity (unless the Grid is built with ``ci_regex=False``).
* The regex engine is POSIX-like: a backslash before an ordinary character
  (``\\-``, ``\\ ``) is not a literal, so this fake rejects it with HTTP 400.
  This is stricter than some NIOS versions on purpose: the tool must never
  depend on undefined escapes.

Requests go through ``requests``' own URL encoding and are decoded again as a
server would, so a parameter name that does not survive encoding fails here.
"""
from __future__ import annotations

import ipaddress
import itertools
import re
from urllib.parse import parse_qsl, urlsplit

import requests

ORDINARY_ESCAPE = re.compile(r"\\([^.^$*+?()\[\]{}|\\])")


class FakeResponse:
    def __init__(self, status: int, payload):
        self.status_code = status
        self._payload = payload
        self.ok = 200 <= status < 300
        self.text = payload if isinstance(payload, str) else ""

    def json(self):
        if isinstance(self._payload, str):
            return {"text": self._payload}
        return self._payload


class FakeGrid:
    def __init__(self, ci_regex: bool = True):
        self.objects: dict[str, list[dict]] = {}
        self.ci_regex = ci_regex
        self.requests: list[tuple[str, list[tuple[str, str]]]] = []
        self._pages: dict[str, tuple[list[dict], int]] = {}
        self._ids = itertools.count(1)
        # requests.Session attributes the client sets
        self.auth = None
        self.verify = True
        self.headers: dict[str, str] = {}

    # ---- data ----
    def add(self, objtype: str, **fields) -> dict:
        n = next(self._ids)
        obj = {"_ref": f"{objtype}/ZG5z{n}:{fields.get('name', n)}", **fields}
        self.objects.setdefault(objtype, []).append(obj)
        return obj

    # ---- requests.Session.get ----
    def get(self, url, params=None, timeout=None):
        full = requests.Request("GET", url, params=params).prepare().url
        parts = urlsplit(full)
        query = parse_qsl(parts.query, keep_blank_values=True)
        objtype = parts.path.split("/wapi/v", 1)[1].split("/", 1)[1]
        self.requests.append((objtype, query))
        try:
            return FakeResponse(200, self._answer(objtype, query))
        except _WapiFail as e:
            return FakeResponse(e.status, e.text)

    def calls(self, objtype: str) -> list[dict]:
        return [dict(q) for ot, q in self.requests if ot == objtype]

    # ---- server logic ----
    def _answer(self, objtype: str, query: list[tuple[str, str]]):
        opts = {k: v for k, v in query if k.startswith("_")}
        filters = [(k, v) for k, v in query if not k.startswith("_")]
        if "_schema" in opts:
            raise _WapiFail(400, "Schema not available in the fake Grid")
        if "_page_id" in opts:
            pid = opts["_page_id"]
            if pid not in self._pages:
                raise _WapiFail(400, "Invalid page id")
            rows, size = self._pages.pop(pid)
            return self._page(rows, size)
        if objtype not in self.objects and objtype != "search":
            return [] if "_paging" not in opts else {"result": []}
        rows = [o for o in self._pool(objtype) if self._match(objtype, o, filters)]
        max_results = int(opts.get("_max_results", -1000))
        if opts.get("_paging") == "1":
            if objtype == "search":
                raise _WapiFail(400, "Paging is not supported for search objects")
            if opts.get("_return_as_object") != "1" or "_max_results" not in opts:
                raise _WapiFail(400, "_paging requires _return_as_object and _max_results")
            return self._page(rows, abs(max_results))
        if max_results < 0 and len(rows) > -max_results:
            raise _WapiFail(400, f"Result set too large (> {-max_results})")
        return rows[:abs(max_results)]

    def _page(self, rows, size):
        out = {"result": rows[:size]}
        if len(rows) > size:
            nxt = f"page{next(self._ids)}"
            self._pages[nxt] = (rows[size:], size)  # later pages keep the page size
            out["next_page_id"] = nxt
        return out

    def _pool(self, objtype):
        if objtype == "search":
            return [o for objs in self.objects.values() for o in objs]
        return self.objects.get(objtype, [])

    def _match(self, objtype, obj, filters) -> bool:
        return all(self._match_one(objtype, obj, k, v) for k, v in filters)

    def _match_one(self, objtype, obj, key, value) -> bool:
        m = re.fullmatch(r"([a-z0-9_]+)(~?)(:?)", key)
        if not m:
            raise _WapiFail(400, f"Unknown argument/field: '{key}'")
        name, is_rx, is_ci = m.group(1), bool(m.group(2)), bool(m.group(3))
        if is_rx and is_ci and not self.ci_regex:
            raise _WapiFail(400, f"Unknown argument/field: '{key}'")
        if is_rx:
            if ORDINARY_ESCAPE.search(value):
                raise _WapiFail(400, f"Invalid regular expression: {value}")
            try:
                rx = re.compile(value, re.I if is_ci else 0)
            except re.error as e:
                raise _WapiFail(400, f"Invalid regular expression: {e}")
            test = rx.search
        elif is_ci:
            def test(s):
                return s.lower() == value.lower()
        else:
            def test(s):
                return s == value
        if objtype == "search":
            if name == "search_string":
                return any(test(s) for s in _strings(obj))
            if name == "address":
                return any(s == value for s in _strings(obj, ("ipv4addr", "ipv6addr",
                                                              "ip_address", "address")))
            if name == "mac_address":
                return any(s.lower() == value.lower()
                           for s in _strings(obj, ("mac", "mac_address", "hardware")))
            if name == "objtype":
                return obj["_ref"].split("/")[0] == value
            raise _WapiFail(400, f"Unknown argument/field: '{key}'")
        if name == "contains_address":
            net = obj.get("network")
            return bool(net) and ipaddress.ip_address(value) in ipaddress.ip_network(net)
        if name == "ipv4addr" and "ipv4addrs" in obj:
            return any(test(a.get("ipv4addr", "")) for a in obj["ipv4addrs"])
        if name == "mac" and "ipv4addrs" in obj:
            return any(test(a.get("mac", "")) for a in obj["ipv4addrs"])
        return any(test(s) for s in _strings({name: obj.get(name)}))


class _WapiFail(Exception):
    def __init__(self, status, text):
        super().__init__(text)
        self.status, self.text = status, text


def _strings(obj, only: tuple[str, ...] | None = None, key: str = ""):
    """Every string value of an object, nested ones too; with ``only``, just the
    values stored under those keys."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not k.startswith("_"):
                yield from _strings(v, only, k)
    elif isinstance(obj, list):
        for v in obj:
            yield from _strings(v, only, key)
    elif isinstance(obj, str) and (only is None or key in only):
        yield obj
