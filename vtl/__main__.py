"""CLI: python -m vtl scan --run before|after | triage | report | import-nessus | assess-windows | servicenow | aging | siem | detect"""

import argparse
import asyncio
import json
import tomllib
from pathlib import Path

from . import aging, baseline, nessus, portscan, registry, report, servicenow, siem, store, trivy, windows
from .prioritize import load_kev, prioritize

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"


def scan(run_label: str, inventory: Path) -> None:
    assets = tomllib.loads(inventory.read_text())["asset"]
    kev = load_kev(DATA / "kev.json")
    db = store.connect(DATA / "vtl.db")
    run_id = store.start_run(db, run_label)
    all_findings, exposure, baseline_results = [], {}, []
    for a in assets:
        exposure[a["name"]] = a.get("exposed", False)
        report.OWNERS[a["name"]] = a.get("owner", "")
        if a["kind"] in ("image", "deps"):
            target = a[run_label] if a["kind"] == "image" else str(ROOT / a[run_label])
            raw = trivy.run_trivy(a["kind"], target, DATA / "raw" / run_label / f"{a['name']}.json")
            found = trivy.parse(a["name"], raw)
            if a["kind"] == "image":
                fs = registry.pull(target)
                results, base_findings = baseline.evaluate(a["name"], fs)
                baseline_results += results
                found += base_findings
        elif a["kind"] == "ports":
            allowed = set(a.get("allowed", []))
            nmap = portscan.nmap_binary()
            if nmap:
                xml = portscan.run_nmap(nmap, a["host"], a["ports"], DATA / "raw" / run_label / f"{a['name']}-nmap.xml")
                found = portscan.nmap_findings(a["name"], portscan.parse_nmap(xml), allowed)
            else:  # fallback: built-in TCP connect scan with banner grab
                open_ports = asyncio.run(portscan.scan(a["host"], portscan.parse_ports(a["ports"])))
                found = portscan.findings(a["name"], a["host"], open_ports, allowed)
        else:
            raise ValueError(a["kind"])
        print(f"{run_label}: {a['name']}: {len(found)} findings")
        all_findings += found
    prios = {f.key: prioritize(f, exposure[f.asset], kev) for f in all_findings}
    store.record(db, run_id, {a["name"] for a in assets}, all_findings, prios)
    store.record_baseline(db, run_id, baseline_results)
    (DATA / f"owners.json").write_text(json.dumps(report.OWNERS))


def import_nessus(path: Path, run_label: str, inventory: Path, db_path: Path) -> None:
    """Record a Tenable Nessus export as a run, with coverage gaps against the host inventory."""
    hosts_cfg = tomllib.loads(inventory.read_text())["host"]
    expected = [h["name"] for h in hosts_cfg]
    exposed = {h["name"]: h.get("exposed", False) for h in hosts_cfg}
    hosts, found = nessus.parse(path)
    found += nessus.coverage(hosts, expected)
    kev = load_kev(DATA / "kev.json")
    db = store.connect(db_path)
    run_id = store.start_run(db, run_label)
    prios = {f.key: prioritize(f, exposed.get(f.asset, False), kev) for f in found}
    store.record(db, run_id, {h["name"] for h in hosts} | set(expected), found, prios,
                 sources={"nessus", "coverage"})
    creds = sum(h["credentialed"] for h in hosts)
    print(f"{run_label}: {len(hosts)} hosts ({creds} credentialed), {len(found)} findings, "
          f"{sum(p == 'P1' for p, _ in prios.values())} P1")


def owner_map() -> dict[str, str]:
    """Asset owner groups from the image inventory run and the Nessus host inventory."""
    owners = json.loads((DATA / "owners.json").read_text()) if (DATA / "owners.json").exists() else {}
    hosts = ROOT / "targets" / "nessus" / "inventory.toml"
    owners.update({h["name"]: h.get("owner", "") for h in tomllib.loads(hosts.read_text())["host"]})
    return owners


def assess_windows(files: list[Path], run_label: str, db_path: Path) -> None:
    kev = load_kev(DATA / "kev.json")
    db = store.connect(db_path)
    run_id = store.start_run(db, run_label)
    hosts, found, results = set(), [], []
    for f in files:
        host, res, fnd = windows.evaluate(f)
        hosts.add(host)
        results += res
        found += fnd
    prios = {f.key: prioritize(f, False, kev) for f in found}
    store.record(db, run_id, hosts, found, prios, sources={"windows-baseline"})
    store.record_baseline(db, run_id, results)
    passed = sum(r["status"] == "pass" for r in results)
    print(f"{run_label}: {len(hosts)} Windows hosts, {passed}/{len(results)} checks pass, {len(found)} findings")


def main() -> None:
    p = argparse.ArgumentParser(prog="vtl")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan")
    s.add_argument("--run", required=True, choices=["before", "after"])
    s.add_argument("--inventory", type=Path, default=ROOT / "targets" / "inventory.toml")
    t = sub.add_parser("triage")
    t.add_argument("--limit", type=int, default=10)
    sub.add_parser("report")
    n = sub.add_parser("import-nessus")
    n.add_argument("file", type=Path)
    n.add_argument("--run", required=True)
    n.add_argument("--inventory", type=Path, default=ROOT / "targets" / "nessus" / "inventory.toml")
    n.add_argument("--db", type=Path, default=DATA / "nessus.db")
    w = sub.add_parser("assess-windows")
    w.add_argument("files", type=Path, nargs="+")
    w.add_argument("--run", required=True)
    w.add_argument("--db", type=Path, default=DATA / "nessus.db")
    sn = sub.add_parser("servicenow")
    sn.add_argument("--run", required=True)
    sn.add_argument("--db", type=Path, default=DATA / "nessus.db")
    sn.add_argument("--instance", required=True, help="https://<instance>.service-now.com; auth from SN_USER, SN_PASSWORD")
    ag = sub.add_parser("aging")
    ag.add_argument("--db", type=Path, default=DATA / "vtl.db")
    e = sub.add_parser("siem")
    e.add_argument("--run", required=True)
    e.add_argument("--db", type=Path, default=DATA / "vtl.db")
    e.add_argument("--out", type=Path)
    e.add_argument("--url", help="HTTP collector; token from VTL_SIEM_TOKEN")
    d = sub.add_parser("detect")
    d.add_argument("events", type=Path, nargs="+", help="SIEM .jsonl feeds from `vtl siem`")
    d.add_argument("--rules", type=Path, default=ROOT / "detections" / "rules.toml")
    args = p.parse_args()

    if args.cmd == "scan":
        scan(args.run, args.inventory)
    elif args.cmd == "triage":
        from . import triage
        print(triage.run(store.connect(DATA / "vtl.db"), args.limit))
    elif args.cmd == "import-nessus":
        import_nessus(args.file, args.run, args.inventory, args.db)
    elif args.cmd == "assess-windows":
        assess_windows(args.files, args.run, args.db)
    elif args.cmd == "servicenow":
        print(servicenow.sync(store.connect(args.db), args.run, args.instance, owner_map()))
    elif args.cmd == "aging":
        out = ROOT / "reports" / f"aging-{args.db.stem}.md"
        out.write_text(aging.render(aging.rows(store.connect(args.db), owner_map())))
        print(out)
    elif args.cmd == "siem":
        evts = siem.events(store.connect(args.db), args.run)
        out = args.out or DATA / "siem" / f"{args.db.stem}-{args.run}.jsonl"
        siem.write_jsonl(evts, out)
        print(f"{len(evts)} events -> {out}")
        if args.url:
            print(f"POST {args.url}: HTTP {siem.post(evts, args.url)}")
    elif args.cmd == "detect":
        from . import detect
        for path in args.events:
            res = detect.compare(args.rules, detect.read_jsonl(path))
            b, t = res["baseline"], res["tuned"]
            print(f"{path.name}: baseline {b['alerts']} alerts, tuned {t['alerts']} alerts; "
                  f"open P1 findings {t['required']}, missed by tuned rules {len(t['missed'])}")
            print(f"  tuned by rule: {t['by_rule']}")
    elif args.cmd == "report":
        owners = DATA / "owners.json"
        if owners.exists():
            report.OWNERS.update(json.loads(owners.read_text()))
        out = ROOT / "reports" / "report.md"
        out.write_text(report.render(store.connect(DATA / "vtl.db")))
        print(out)


if __name__ == "__main__":
    main()
