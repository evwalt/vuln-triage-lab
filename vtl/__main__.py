"""CLI: python -m vtl scan --run before|after | triage | report | import-nessus | siem"""

import argparse
import asyncio
import json
import tomllib
from pathlib import Path

from . import baseline, nessus, portscan, registry, report, siem, store, trivy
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
    store.record(db, run_id, {h["name"] for h in hosts} | set(expected), found, prios)
    creds = sum(h["credentialed"] for h in hosts)
    print(f"{run_label}: {len(hosts)} hosts ({creds} credentialed), {len(found)} findings, "
          f"{sum(p == 'P1' for p, _ in prios.values())} P1")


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
    e = sub.add_parser("siem")
    e.add_argument("--run", required=True)
    e.add_argument("--db", type=Path, default=DATA / "vtl.db")
    e.add_argument("--out", type=Path)
    e.add_argument("--url", help="HTTP collector; token from VTL_SIEM_TOKEN")
    args = p.parse_args()

    if args.cmd == "scan":
        scan(args.run, args.inventory)
    elif args.cmd == "triage":
        from . import triage
        print(triage.run(store.connect(DATA / "vtl.db"), args.limit))
    elif args.cmd == "import-nessus":
        import_nessus(args.file, args.run, args.inventory, args.db)
    elif args.cmd == "siem":
        evts = siem.events(store.connect(args.db), args.run)
        out = args.out or DATA / "siem" / f"{args.db.stem}-{args.run}.jsonl"
        siem.write_jsonl(evts, out)
        print(f"{len(evts)} events -> {out}")
        if args.url:
            print(f"POST {args.url}: HTTP {siem.post(evts, args.url)}")
    elif args.cmd == "report":
        owners = DATA / "owners.json"
        if owners.exists():
            report.OWNERS.update(json.loads(owners.read_text()))
        out = ROOT / "reports" / "report.md"
        out.write_text(report.render(store.connect(DATA / "vtl.db")))
        print(out)


if __name__ == "__main__":
    main()
