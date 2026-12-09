"""Regression tests for the search mode, run against an in-memory Grid
(tests/fake_wapi.py) that applies the WAPI rules on limits, paging, regex
and case. No real Infoblox is needed."""
import json

import pytest
from conftest import hits, ia, make_collector, make_wapi, run_search
from fake_wapi import FakeGrid


def names(result):
    return sorted(h["name"] for h in hits(result))


# ---------------------------------------------------------------- limits
class TestMoreThan1000Results:
    def test_global_search_returns_every_object(self, grid):
        for i in range(1500):
            grid.add("record:a", name=f"web-{i:04d}.corp.local",
                     ipv4addr=f"10.0.{i // 250}.{i % 250}", view="default")
        r, c = run_search(grid, "web", "--global")
        assert r.summary["total"] == 1500
        assert c.errors == []

    def test_text_entry_uses_global_search_without_flag(self, grid):
        for i in range(1200):
            grid.add("record:cname", name=f"alias{i}.corp.local",
                     canonical="app.corp.local", view="default")
        r, c = run_search(grid, "alias")
        assert r.summary["total"] == 1200
        assert c.errors == []

    def test_global_search_never_sends_negative_max_results(self, grid):
        grid.add("record:a", name="web.corp.local", ipv4addr="10.0.0.1", view="default")
        run_search(grid, "web", "--global")
        sent = [int(q["_max_results"]) for q in grid.calls("search")]
        assert sent and all(v > 0 for v in sent)

    def test_specific_lookup_follows_paging_past_1000(self, grid):
        for i in range(1500):
            grid.add("lease", client_hostname=f"pc{i:04d}",
                     address=f"10.1.{i // 250}.{i % 250}", network_view="default",
                     hardware=f"00:11:22:33:{i // 256:02x}:{i % 256:02x}",
                     binding_state="ACTIVE")
        r, c = run_search(grid, "pc.corp.local", "--no-fallback")
        assert sum(h["objtype"] == "lease" for h in hits(r)) == 1500
        assert c.errors == []

    def test_wapi_get_reads_every_page(self, grid):
        for i in range(2500):
            grid.add("network", network=f"10.{i // 256}.{i % 256}.0/24",
                     network_view="default")
        w = make_wapi(grid)
        assert len(w.get("network")) == 2500
        assert len(grid.calls("network")) == 3          # 1000 + 1000 + 500
        assert w.truncated == {}

    def test_paged_truncation_is_recorded(self, grid):
        for i in range(2500):
            grid.add("network", network=f"10.{i // 256}.{i % 256}.0/24")
        w = make_wapi(grid)
        assert len(w.get("network", limit=1200)) == 1200
        assert w.truncated == {"network": 1200}

    def test_unpaged_truncation_is_reported_to_the_user(self, grid, capsys):
        for i in range(50):
            grid.add("record:a", name=f"web{i}.corp.local", ipv4addr=f"10.0.0.{i}",
                     view="default")
        r, _ = run_search(grid, "web", "--global", "--limit", "10")
        assert r.summary["total"] == 10
        assert r.summary["truncated"] == {"search": 10}
        assert "--limit" in capsys.readouterr().err

    def test_no_truncation_warning_when_everything_fits(self, grid, capsys):
        grid.add("record:a", name="web.corp.local", ipv4addr="10.0.0.1", view="default")
        r, _ = run_search(grid, "web", "--global")
        assert "truncated" not in r.summary
        assert "--limit" not in capsys.readouterr().err


# ---------------------------------------------------------------- case
@pytest.mark.parametrize("ci_regex", [True, False], ids=["grid-accepts-~:", "grid-refuses-~:"])
class TestCaseInsensitive:
    def test_lowercase_query_finds_uppercase_name(self, ci_regex):
        g = FakeGrid(ci_regex=ci_regex)
        g.add("record:a", name="WEB01.Corp.Local", ipv4addr="10.0.0.1", view="default")
        r, c = run_search(g, "web01", "--global")
        assert names(r) == ["WEB01.Corp.Local"]

    def test_uppercase_query_finds_lowercase_name(self, ci_regex):
        g = FakeGrid(ci_regex=ci_regex)
        g.add("record:host", name="db01.corp.local",
              ipv4addrs=[{"ipv4addr": "10.0.0.2"}], view="default")
        r, _ = run_search(g, "DB01")
        assert names(r) == ["db01.corp.local"]

    def test_refused_modifier_is_probed_once(self, ci_regex):
        g = FakeGrid(ci_regex=ci_regex)
        g.add("record:a", name="Web01.corp", ipv4addr="10.0.0.1", view="default")
        r, c = run_search(g, "web01", "web02", "WEB0")
        probes = [q for q in g.calls("search") if "search_string~:" in q]
        assert len(probes) == (3 if ci_regex else 1)
        assert c.errors == []


# ---------------------------------------------------------------- escaping
class TestLiteralText:
    def test_dash_in_name(self, grid):
        grid.add("record:a", name="srv-web01.corp.local", ipv4addr="10.0.0.1",
                 view="default")
        r, c = run_search(grid, "srv-web01")
        assert names(r) == ["srv-web01.corp.local"]
        assert c.errors == []

    def test_dash_with_global_and_fqdn(self, grid):
        grid.add("record:a", name="srv-web01.corp.local", ipv4addr="10.0.0.1",
                 view="default")
        grid.add("record:cname", name="www-alias.corp.local",
                 canonical="srv-web01.corp.local", view="default")
        r, c = run_search(grid, "srv-web01.corp.local", "--global")
        assert {"srv-web01.corp.local", "www-alias.corp.local"} <= set(names(r))
        assert c.errors == []

    def test_dot_is_literal(self, grid):
        grid.add("record:a", name="a.b.corp", ipv4addr="10.0.0.1", view="default")
        grid.add("record:a", name="axb.corp", ipv4addr="10.0.0.2", view="default")
        r, _ = run_search(grid, "a.b", "--global")
        assert names(r) == ["a.b.corp"]

    @pytest.mark.parametrize("text", ["rack 12", "app [prod]", "cost $5+tax", "a|b (x)",
                                      "path\\dir", "100%", "#tag", "x&y", "~home"])
    def test_special_characters_in_comment(self, grid, text):
        grid.add("record:a", name="web.corp.local", ipv4addr="10.0.0.1",
                 view="default", comment=f"note: {text} end")
        grid.add("record:a", name="other.corp.local", ipv4addr="10.0.0.2",
                 view="default", comment="nothing here")
        r, c = run_search(grid, text, "--global")
        assert names(r) == ["web.corp.local"]
        assert c.errors == []

    def test_regex_mode_passes_pattern_through(self, grid):
        grid.add("record:a", name="peski-01.corp", ipv4addr="10.0.0.1", view="default")
        grid.add("record:a", name="peski-02.corp", ipv4addr="10.0.0.2", view="default")
        grid.add("record:a", name="other.corp", ipv4addr="10.0.0.3", view="default")
        r, c = run_search(grid, "^peski-0[12]", "--global", "--regex")
        assert names(r) == ["peski-01.corp", "peski-02.corp"]
        assert c.errors == []


class TestEscapeHelpers:
    @pytest.mark.parametrize("text,expected", [
        ("srv-web01", "srv-web01"),
        ("a.b", r"a\.b"),
        ("rack 12", "rack 12"),
        ("x(1)+[2]", r"x\(1\)\+\[2\]"),
        ("a\\b", r"a\\b"),
        ("^$*?{}|", r"\^\$\*\?\{\}\|"),
    ])
    def test_wapi_escape(self, text, expected):
        assert ia.wapi_escape(text) == expected

    def test_wapi_escape_round_trips_as_literal(self):
        import re
        for text in ["srv-web01.corp", "a b", "x(1)+[2]", "a\\b", "^$*?{}|", "ñandú"]:
            assert re.fullmatch(ia.wapi_escape(text), text)

    @pytest.mark.parametrize("pattern,expected", [
        ("web01", "[wW][eE][bB]01"),
        (r"a\.b", r"[aA]\.[bB]"),
        (r"\d+x", r"\d+[xX]"),
        ("[a-z]q", "[a-z][qQ]"),
        ("ñ", "[ñÑ]"),
    ])
    def test_ci_regex(self, pattern, expected):
        assert ia.ci_regex(pattern) == expected


# ---------------------------------------------------------------- dedupe
class TestDuplicates:
    def test_distinct_objects_with_same_data_are_kept(self, grid):
        for _ in range(2):
            grid.add("record:a", name="dup.corp.local", ipv4addr="10.0.0.9", view="default")
        r, _ = run_search(grid, "dup.corp.local", "--no-fallback")
        assert sum(h["objtype"] == "record:a" for h in hits(r)) == 2

    def test_same_object_from_two_lookups_is_listed_once(self, grid):
        grid.add("record:a", name="one.corp.local", ipv4addr="10.0.0.1", view="default")
        r, _ = run_search(grid, "one.corp.local", "--global")
        refs = [h["ref"] for h in hits(r)]
        assert len(refs) == len(set(refs))
        assert sum(h["objtype"] == "record:a" for h in hits(r)) == 1


# ---------------------------------------------------------------- errors
class TestErrorsAreVisible:
    def test_invalid_regex_is_reported(self, grid, capsys):
        grid.add("record:a", name="web.corp.local", ipv4addr="10.0.0.1", view="default")
        r, c = run_search(grid, "(", "--regex")
        assert r.summary["total"] == 0
        assert any("search" in e for e in c.errors)
        ia.print_summary(r, c)
        assert "failed" in capsys.readouterr().err

    def test_broad_search_does_not_fail_silently(self, grid):
        for i in range(3000):
            grid.add("record:txt", name=f"t{i}.corp", text="v=spf1 include:x", view="default")
        r, c = run_search(grid, "spf1", "--global")
        assert c.errors == []
        assert r.summary["total"] == 3000


# ---------------------------------------------------------------- IP / MAC
class TestAddressSearches:
    def test_ip_global_uses_address_search(self, grid):
        grid.add("record:host", name="h.corp.local",
                 ipv4addrs=[{"ipv4addr": "10.1.1.5"}], view="default")
        r, _ = run_search(grid, "10.1.1.5", "--global")
        assert {"address": "10.1.1.5"} in [
            {k: v for k, v in q.items() if k == "address"} for q in grid.calls("search")]
        assert "h.corp.local" in names(r)

    @pytest.mark.parametrize("mac", ["AA-BB-CC-DD-EE-FF", "aabb.ccdd.eeff", "AABBCCDDEEFF"])
    def test_mac_formats_are_normalised(self, grid, mac):
        grid.add("fixedaddress", name="printer", ipv4addr="10.2.0.7",
                 mac="aa:bb:cc:dd:ee:ff", network_view="default")
        r, c = run_search(grid, mac, "--global", "--no-follow")
        assert any(q.get("mac_address") == "aa:bb:cc:dd:ee:ff" for q in grid.calls("search"))
        assert "printer" in names(r)
        assert c.errors == []

    def test_ip_finds_records_and_network(self, grid):
        grid.add("record:a", name="web.corp.local", ipv4addr="10.3.0.10", view="default")
        grid.add("record:ptr", name="10.0.3.10.in-addr.arpa", ipv4addr="10.3.0.10",
                 ptrdname="web.corp.local", view="default")
        grid.add("network", network="10.3.0.0/24", network_view="default")
        r, _ = run_search(grid, "10.3.0.10")
        types = {h["objtype"] for h in hits(r)}
        assert {"record:a", "record:ptr", "network"} <= types


# ---------------------------------------------------------------- flow
class TestFlow:
    def test_fallback_to_global_when_nothing_specific(self, grid):
        grid.add("record:a", name="x.corp.local", ipv4addr="10.0.0.1", view="default",
                 comment="old name was legacy.corp.local")
        r, _ = run_search(grid, "legacy.corp.local")
        assert names(r) == ["x.corp.local"]
        assert r.summary["global_fallback"] == 1

    def test_no_fallback_flag(self, grid):
        grid.add("record:a", name="x.corp.local", ipv4addr="10.0.0.1", view="default",
                 comment="legacy.corp.local")
        r, _ = run_search(grid, "legacy.corp.local", "--no-fallback")
        assert r.summary["total"] == 0
        assert grid.calls("search") == []

    def test_several_entries_from_hostfile(self, grid, tmp_path):
        for i, n in enumerate(("alpha", "beta", "gamma")):
            grid.add("record:a", name=f"{n}.corp.local", ipv4addr=f"10.0.0.{i + 1}",
                     view="default")
        hf = tmp_path / "hosts.txt"
        hf.write_text("# list\nalpha.corp.local\nbeta.corp.local  gamma.corp.local\n"
                      "127.0.0.1 localhost\n")
        r, _ = run_search(grid, "-hf", str(hf))
        per = {row["query"]: row["results"] for row in r.sections[1].rows}
        assert per == {"alpha.corp.local": 1, "beta.corp.local": 1, "gamma.corp.local": 1}

    def test_type_filter(self, grid):
        grid.add("record:a", name="web.corp.local", ipv4addr="10.0.0.1", view="default")
        grid.add("fixedaddress", name="web-fixed", ipv4addr="10.0.0.2", mac="aa:bb:cc:00:00:01",
                 network_view="default")
        r, _ = run_search(grid, "web", "--type", "dhcp")
        assert {h["section"] for h in hits(r)} == {"DHCP"}

    def test_cli_json_end_to_end(self, grid, monkeypatch, capsys):
        for i in range(1100):
            grid.add("record:a", name=f"node{i}.corp.local", ipv4addr="10.9.0.1",
                     view="default")
        monkeypatch.setattr(ia, "connect", lambda args, interactive=False: make_wapi(grid))
        rc = ia.main(["search", "node", "--global", "--format", "json", "--no-progress",
                      "--url", "gm.example.test", "-u", "user", "-p", "secret"])
        assert rc == 0
        out = json.loads(capsys.readouterr().out)
        assert out["summary"]["total"] == 1100
        assert len(out["sections"]["results"]) == 1100


def test_collector_records_each_query(grid):
    c = make_collector(grid)
    assert c.q("record:a") == []
    assert c.errors == []
