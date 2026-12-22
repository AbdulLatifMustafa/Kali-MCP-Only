"""Parser for Nmap XML (-oX -) and standard text output."""

from __future__ import annotations

import logging
import re
import xml.etree.ElementTree as ET
from typing import Any

_PORT_LINE_RE = re.compile(r"^(\d+)/(tcp|udp)\s+(\S+)\s+(\S+)(?:\s+(.*))?$")
_HOST_RE = re.compile(r"^Nmap scan report for\s+(?:(\S+)\s+\()?([0-9a-fA-F.:]+)\)?")


def parse_nmap_output(raw: str) -> dict[str, Any]:
    text = raw.strip()
    if "<nmaprun" in text:
        try:
            return _parse_xml(text)
        except ET.ParseError as exc:
            logging.getLogger(__name__).debug("nmap XML parse fallback to text: %s", exc)
    return _parse_text(text)


def _parse_xml(xml_text: str) -> dict[str, Any]:
    start = xml_text.find("<nmaprun")
    root = ET.fromstring(xml_text[start:])
    hosts: list[dict[str, Any]] = []
    for h in root.findall("host"):
        status_el = h.find("status")
        state = status_el.attrib.get("state", "unknown") if status_el is not None else "unknown"
        addr_el = h.find("address")
        ip = addr_el.attrib.get("addr", "") if addr_el is not None else ""
        hn_el = h.find("hostnames/hostname")
        hostname = hn_el.attrib.get("name", "") if hn_el is not None else ""
        ports: list[dict[str, Any]] = []
        for p in h.findall("ports/port"):
            st = p.find("state")
            sv = p.find("service")
            cpes = [c.text for c in (sv.findall("cpe") if sv is not None else []) if c.text]
            scripts = {s.attrib.get("id", ""): s.attrib.get("output", "") for s in p.findall("script")}
            ports.append({
                "port": int(p.attrib.get("portid", 0)),
                "protocol": p.attrib.get("protocol", "tcp"),
                "state": st.attrib.get("state", "") if st is not None else "",
                "service": sv.attrib.get("name", "") if sv is not None else "",
                "product": sv.attrib.get("product", "") if sv is not None else "",
                "version": sv.attrib.get("version", "") if sv is not None else "",
                "extrainfo": sv.attrib.get("extrainfo", "") if sv is not None else "",
                "cpes": cpes,
                "scripts": scripts,
            })
        hosts.append({"ip": ip, "hostname": hostname, "state": state, "ports": ports})
    return {
        "tool": "nmap",
        "format": "xml",
        "scanner_version": root.attrib.get("version", ""),
        "host_count": len(hosts),
        "open_ports_total": sum(1 for h in hosts for p in h["ports"] if p["state"] == "open"),
        "hosts": hosts,
    }


def _parse_text(text: str) -> dict[str, Any]:
    hosts: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    ver_m = re.search(r"Starting Nmap\s+([0-9.]+)", text)
    for raw_ln in text.splitlines():
        ln = raw_ln.strip()
        hm = _HOST_RE.match(ln)
        if hm:
            if cur:
                hosts.append(cur)
            cur = {"hostname": hm.group(1) or "", "ip": hm.group(2), "state": "up", "ports": []}
            continue
        pm = _PORT_LINE_RE.match(ln)
        if pm and cur is not None:
            rest = (pm.group(5) or "").strip()
            parts = rest.split(" ", 1) if rest else []
            product = parts[0] if parts else ""
            version = parts[1] if len(parts) > 1 else ""
            cur["ports"].append({
                "port": int(pm.group(1)),
                "protocol": pm.group(2),
                "state": pm.group(3),
                "service": pm.group(4),
                "product": product,
                "version": version,
                "extrainfo": "",
                "cpes": [],
                "scripts": {},
            })
    if cur:
        hosts.append(cur)
    return {
        "tool": "nmap",
        "format": "text",
        "scanner_version": ver_m.group(1) if ver_m else "",
        "host_count": len(hosts),
        "open_ports_total": sum(1 for h in hosts for p in h["ports"] if p["state"] == "open"),
        "hosts": hosts,
    }
