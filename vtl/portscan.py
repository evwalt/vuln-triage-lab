"""TCP connect port scan with banner grab, checked against the host's approved ports.

A connect scan needs no raw-socket privileges. It finds listening services, records any
banner, and flags every open port the inventory does not approve, plus cleartext
protocols on any port.
"""

import asyncio

from .models import Finding

CLEARTEXT_HINTS = {
    b"HTTP/": "cleartext HTTP",
    b"220 ": "FTP or SMTP greeting (cleartext)",
    b"+OK": "POP3 greeting (cleartext)",
}


def parse_ports(spec: str) -> list[int]:
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            lo, hi = part.split("-")
            ports.update(range(int(lo), int(hi) + 1))
        elif part:
            ports.add(int(part))
    return sorted(p for p in ports if 0 < p < 65536)


async def _probe(host: str, port: int, timeout: float) -> tuple[int, bytes] | None:
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
    except (OSError, asyncio.TimeoutError):
        return None
    banner = b""
    try:
        # Many services greet first; HTTP needs a request to answer.
        banner = await asyncio.wait_for(reader.read(256), 0.5)
    except asyncio.TimeoutError:
        try:
            writer.write(b"HEAD / HTTP/1.0\r\n\r\n")
            await writer.drain()
            banner = await asyncio.wait_for(reader.read(256), 0.8)
        except (OSError, asyncio.TimeoutError):
            pass
    except OSError:
        pass
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass
    return port, banner


async def scan(host: str, ports: list[int], timeout: float = 0.3, concurrency: int = 500) -> dict[int, bytes]:
    sem = asyncio.Semaphore(concurrency)

    async def guarded(p: int):
        async with sem:
            return await _probe(host, p, timeout)

    results = await asyncio.gather(*(guarded(p) for p in ports))
    return {port: banner for r in results if r for port, banner in [r]}


def findings(asset: str, host: str, open_ports: dict[int, bytes], allowed: set[int]) -> list[Finding]:
    out: list[Finding] = []
    for port, banner in sorted(open_ports.items()):
        hint = next((label for marker, label in CLEARTEXT_HINTS.items() if banner.startswith(marker)), "")
        first_line = banner.split(b"\r\n", 1)[0].decode("latin-1", "replace")[:80]
        if port not in allowed:
            out.append(Finding(
                asset=asset, source="ports", rule_id="unapproved-open-port",
                severity="HIGH" if hint else "MEDIUM",
                title=f"Port {port} open but not approved for this host",
                package=f"{host}:{port}",
                detail=f"{hint}; banner: {first_line}" if hint else f"banner: {first_line or '(none)'}",
            ))
        elif hint:
            out.append(Finding(
                asset=asset, source="ports", rule_id="cleartext-service",
                severity="MEDIUM", title=f"Approved port {port} serves a cleartext protocol",
                package=f"{host}:{port}", detail=f"{hint}; banner: {first_line}",
            ))
    return out


# --- Nmap -------------------------------------------------------------------
# When Nmap is available, use its service/version detection (-sV) instead of the
# banner grab above. Set NMAP to the binary path, or put nmap on PATH.

import os
import shutil
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

CLEARTEXT_SERVICES = {"http", "ftp", "telnet", "smtp", "pop3", "imap", "ldap", "snmp", "vnc"}


def nmap_binary() -> str | None:
    return os.environ.get("NMAP") or shutil.which("nmap")


def run_nmap(binary: str, host: str, ports: str, out: Path) -> str:
    out.parent.mkdir(parents=True, exist_ok=True)
    # -sT: TCP connect scan (no root needed); -sV: service and version detection.
    subprocess.run([binary, "-sT", "-sV", "-Pn", "-p", ports, "-oX", str(out), host],
                   check=True, capture_output=True)
    return out.read_text()


def parse_nmap(xml_text: str) -> list[dict]:
    services = []
    for host in ET.fromstring(xml_text).iter("host"):
        addr = host.find("address").get("addr")
        for port in host.iter("port"):
            if port.find("state").get("state") != "open":
                continue
            svc = port.find("service")
            services.append({
                "host": addr,
                "port": int(port.get("portid")),
                "service": svc.get("name", "") if svc is not None else "",
                "product": " ".join(filter(None, [svc.get("product", ""), svc.get("version", "")])) if svc is not None else "",
                "tunnel": svc.get("tunnel", "") if svc is not None else "",
            })
    return services


def nmap_findings(asset: str, services: list[dict], allowed: set[int]) -> list[Finding]:
    out: list[Finding] = []
    for s in services:
        cleartext = s["service"] in CLEARTEXT_SERVICES and s["tunnel"] != "ssl"
        label = f"{s['service'] or 'unknown'} {s['product']}".strip()
        where = f"{s['host']}:{s['port']}"
        if s["port"] not in allowed:
            out.append(Finding(asset=asset, source="ports", rule_id="unapproved-open-port",
                               severity="HIGH" if cleartext else "MEDIUM",
                               title=f"Port {s['port']} open but not approved for this host",
                               package=where, installed=s["product"],
                               detail=f"nmap -sV: {label}" + ("; cleartext protocol" if cleartext else "")))
        elif cleartext:
            out.append(Finding(asset=asset, source="ports", rule_id="cleartext-service", severity="MEDIUM",
                               title=f"Approved port {s['port']} serves a cleartext protocol",
                               package=where, installed=s["product"], detail=f"nmap -sV: {label}"))
    return out
