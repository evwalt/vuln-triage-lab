import asyncio
import json
import socket
import stat
import threading
from pathlib import Path

import pytest

from vtl import baseline, portscan, store, trivy
from vtl.models import Finding
from vtl.prioritize import prioritize
from vtl.registry import ImageFS, _apply_layer
from vtl.triage import validate

KEV = {"CVE-2021-44228": {"cveID": "CVE-2021-44228"}}


def f(**kw):
    base = dict(asset="a", source="trivy-os", rule_id="CVE-1", severity="HIGH", title="t", package="p")
    return Finding(**{**base, **kw})


# --- prioritization ---------------------------------------------------------

def test_kev_beats_severity():
    assert prioritize(f(rule_id="CVE-2021-44228", severity="LOW"), False, KEV)[0] == "P1"


def test_critical_exposed_fixable_is_p1_but_unfixable_is_p2():
    assert prioritize(f(severity="CRITICAL", fixed="1.2"), True, {})[0] == "P1"
    prio, reason = prioritize(f(severity="CRITICAL"), True, {})
    assert prio == "P2" and "compensating control" in reason


def test_same_critical_on_internal_asset_drops():
    assert prioritize(f(severity="CRITICAL", fixed="1.2"), False, {})[0] == "P2"


def test_unapproved_cleartext_port_is_p1():
    assert prioritize(f(source="ports", rule_id="unapproved-open-port", severity="HIGH"), False, {})[0] == "P1"


# --- trivy parsing ----------------------------------------------------------

def test_parse_dedupes_and_tags_source():
    report = {"Results": [
        {"Class": "os-pkgs", "Target": "debian", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-9", "Severity": "HIGH", "PkgName": "openssl", "InstalledVersion": "1", "FixedVersion": "2"},
            {"VulnerabilityID": "CVE-9", "Severity": "HIGH", "PkgName": "openssl", "InstalledVersion": "1", "FixedVersion": "2"}]},
        {"Class": "lang-pkgs", "Target": "requirements.txt", "Vulnerabilities": [
            {"VulnerabilityID": "GHSA-x", "Severity": "MEDIUM", "PkgName": "jinja2", "InstalledVersion": "2.11.2"}]}]}
    out = trivy.parse("web", report)
    assert len(out) == 2
    assert {x.source for x in out} == {"trivy-os", "trivy-lang"}
    assert not next(x for x in out if x.rule_id == "GHSA-x").fixable


# --- baseline ---------------------------------------------------------------

def fs(files=None, modes=None):
    return ImageFS(ref="x", files=files or {}, modes=modes or {})


def test_baseline_flags_extra_uid0_empty_password_and_suid():
    image = fs(
        files={"etc/passwd": "root:x:0:0::/root:/bin/bash\ntoor:x:0:0::/root:/bin/sh\ndaemon:x:1:1::/:/usr/sbin/nologin\n",
               "etc/shadow": "root:*:1::::::\ntoor::1::::::\n",
               "etc/login.defs": "PASS_MAX_DAYS 99999\nPASS_MIN_DAYS 0\n"},
        modes={"usr/bin/passwd": 0o4755, "usr/bin/wall": 0o2755, "usr/local/bin/backdoor": 0o4755,
               "etc/app.conf": 0o666, "tmp/": 0o1777})
    results, findings = baseline.evaluate("img", image)
    status = {r["rule"]: r["status"] for r in results}
    assert status["BL-03"] == "fail" and status["BL-04"] == "fail"
    assert status["BL-06"] == "fail" and status["BL-07"] == "fail"
    assert status["BL-08"] == "n/a"
    assert "/usr/local/bin/backdoor" in next(r["evidence"] for r in results if r["rule"] == "BL-06")
    assert {x.rule_id for x in findings} >= {"BL-01", "BL-03", "BL-04", "BL-06", "BL-07"}


def test_whiteout_removes_file_from_earlier_layer(tmp_path):
    import io, tarfile

    def layer(entries):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as t:
            for name, mode in entries:
                info = tarfile.TarInfo(name); info.mode = mode
                t.addfile(info, io.BytesIO(b""))
        return buf.getvalue()

    image = ImageFS(ref="x")
    _apply_layer(image, layer([("usr/bin/wall", 0o2755)]))
    _apply_layer(image, layer([("usr/bin/.wh.wall", 0o644)]))
    assert "usr/bin/wall" not in image.modes


# --- port scan against a real socket -----------------------------------------

def test_portscan_finds_real_http_listener():
    srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen()
    port = srv.getsockname()[1]

    def serve():
        conn, _ = srv.accept()
        conn.recv(64)
        conn.sendall(b"HTTP/1.0 200 OK\r\n\r\n")
        conn.close()

    threading.Thread(target=serve, daemon=True).start()
    open_ports = asyncio.run(portscan.scan("127.0.0.1", [port, port + 1]))
    srv.close()
    assert port in open_ports
    out = portscan.findings("host", "127.0.0.1", open_ports, allowed=set())
    assert out[0].rule_id == "unapproved-open-port" and "cleartext HTTP" in out[0].detail


# --- store lifecycle ---------------------------------------------------------

def test_missing_finding_is_closed_in_next_run(tmp_path):
    db = store.connect(tmp_path / "t.db")
    a, b = f(rule_id="CVE-A"), f(rule_id="CVE-B")
    r1 = store.start_run(db, "before")
    store.record(db, r1, {"a"}, [a, b], {a.key: ("P2", ""), b.key: ("P2", "")})
    r2 = store.start_run(db, "after")
    store.record(db, r2, {"a"}, [a], {a.key: ("P2", "")})
    fixed = dict(db.execute("SELECT key, fixed_run FROM findings").fetchall())
    assert fixed[b.key] == r2 and fixed[a.key] is None


# --- AI triage output validation (no API call) --------------------------------

GOOD = {"risk_summary": "s", "exploit_precondition": "p", "compensating_control": "c",
        "recommended_action": "apply-compensating-control", "confidence": "medium"}


def test_validate_accepts_schema_output():
    assert validate(json.dumps(GOOD)).confidence == "medium"


@pytest.mark.parametrize("bad", [
    {**GOOD, "recommended_action": "auto-close"},
    {**GOOD, "confidence": "certain"},
    {k: v for k, v in GOOD.items() if k != "compensating_control"},
])
def test_validate_rejects_out_of_schema_output(bad):
    with pytest.raises(Exception):
        validate(json.dumps(bad))


NMAP_XML = """<?xml version="1.0"?><nmaprun><host><address addr="127.0.0.1" addrtype="ipv4"/>
<ports>
<port protocol="tcp" portid="8080"><state state="open"/><service name="http" product="SimpleHTTPServer" version="0.6"/></port>
<port protocol="tcp" portid="8443"><state state="open"/><service name="http" tunnel="ssl" product="nginx"/></port>
<port protocol="tcp" portid="8081"><state state="closed"/><service name="http"/></port>
</ports></host></nmaprun>"""


def test_nmap_xml_flags_unapproved_cleartext_and_skips_approved_tls():
    services = portscan.parse_nmap(NMAP_XML)
    assert [s["port"] for s in services] == [8080, 8443]
    out = portscan.nmap_findings("host", services, allowed={8443})
    assert len(out) == 1
    assert out[0].rule_id == "unapproved-open-port" and out[0].severity == "HIGH"
    assert "SimpleHTTPServer 0.6" in out[0].installed


# --- Tenable Nessus import and SIEM export ----------------------------------

NESSUS = Path(__file__).resolve().parent.parent / "targets" / "nessus"


def test_nessus_parse_maps_severity_skips_info_and_marks_fixable():
    from vtl import nessus
    hosts, found = nessus.parse(NESSUS / "sample-before.nessus")
    assert {h["name"] for h in hosts} == {"win-fs01", "ws-north-12", "sw-core-01", "printer-3f"}
    assert not any(x.rule_id == "NESSUS-19506" for x in found)  # severity 0 skipped
    spooler = next(x for x in found if x.rule_id == "CVE-2021-34527")
    assert spooler.severity == "CRITICAL" and spooler.fixable and spooler.package == "win-fs01:445/tcp"
    signing = next(x for x in found if x.rule_id == "NESSUS-900003")
    assert signing.severity == "MEDIUM" and not signing.fixable


def test_nessus_coverage_flags_missing_uncredentialed_and_unmanaged_hosts():
    from vtl import nessus
    hosts, _ = nessus.parse(NESSUS / "sample-before.nessus")
    gaps = {(g.asset, g.rule_id) for g in nessus.coverage(hosts, ["win-fs01", "ws-north-12", "sw-core-01", "nas-02"])}
    assert gaps == {("nas-02", "not-scanned"), ("ws-north-12", "uncredentialed-scan"),
                    ("printer-3f", "unmanaged-asset")}


def test_siem_events_track_new_open_and_closed(tmp_path):
    from vtl import siem
    db = store.connect(tmp_path / "s.db")
    r1 = store.start_run(db, "before")
    a, b = f(rule_id="CVE-A", asset="h"), f(rule_id="CVE-B", asset="h")
    store.record(db, r1, {"h"}, [a, b], {a.key: ("P1", "in CISA KEV"), b.key: ("P2", "x")})
    assert {e["Status"] for e in siem.events(db, "before")} == {"new"}
    r2 = store.start_run(db, "after")
    store.record(db, r2, {"h"}, [b], {b.key: ("P2", "x")})
    by_rule = {e["RuleId"]: e for e in siem.events(db, "after")}
    assert by_rule["CVE-A"]["Status"] == "closed" and by_rule["CVE-A"]["KnownExploited"]
    assert by_rule["CVE-B"]["Status"] == "open"


def test_siem_post_sends_ndjson_with_bearer_token(monkeypatch):
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from vtl import siem
    got = {}

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            got["auth"] = self.headers.get("Authorization")
            got["body"] = self.rfile.read(int(self.headers["Content-Length"])).decode()
            self.send_response(202)
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.handle_request, daemon=True).start()
    monkeypatch.setenv("VTL_SIEM_TOKEN", "t0k")
    status = siem.post([{"RuleId": "CVE-A"}, {"RuleId": "CVE-B"}], f"http://127.0.0.1:{srv.server_port}/ingest")
    srv.server_close()
    assert status == 202 and got["auth"] == "Bearer t0k"
    assert [json.loads(l)["RuleId"] for l in got["body"].splitlines()] == ["CVE-A", "CVE-B"]
