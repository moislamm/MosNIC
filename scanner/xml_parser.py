"""Parse nmap -oX XML output (xml.etree) into plain dicts.

Returns {"hosts": [ {ip, hostname, mac, mac_vendor, status, os_name,
os_confidence, ports: [{port, protocol, state, service, product, version,
banner}]} ]}. Pure function — no DB, no subprocess, fully unit-testable.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET


def parse_nmap_xml(xml_text: str) -> dict:
    if not xml_text or not xml_text.strip():
        return {"hosts": []}
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as e:
        raise ValueError(f"Invalid nmap XML: {e}")
    hosts = []
    for host in root.findall("host"):
        status_el = host.find("status")
        if status_el is not None and status_el.get("state") != "up":
            continue
        ip = mac = mac_vendor = hostname = None
        for addr in host.findall("address"):
            if addr.get("addrtype") == "ipv4" or addr.get("addrtype") == "ipv6":
                ip = addr.get("addr")
            elif addr.get("addrtype") == "mac":
                mac = addr.get("addr")
                mac_vendor = addr.get("vendor")
        hn = host.find("hostnames/hostname")
        if hn is not None:
            hostname = hn.get("name")
        os_name = None
        os_confidence = None
        osmatch = host.find("os/osmatch")
        if osmatch is not None:
            os_name = osmatch.get("name")
            try:
                os_confidence = int(osmatch.get("accuracy") or 0) or None
            except ValueError:
                os_confidence = None
        ports = []
        ports_el = host.find("ports")
        if ports_el is not None:
            for p in ports_el.findall("port"):
                state_el = p.find("state")
                svc_el = p.find("service")
                banner = ""
                for script in p.findall("script"):
                    banner += f"{script.get('id')}: {script.get('output')}\n"
                ports.append({
                    "port": int(p.get("portid")),
                    "protocol": p.get("protocol", "tcp"),
                    "state": state_el.get("state") if state_el is not None else "unknown",
                    "service": svc_el.get("name") if svc_el is not None else None,
                    "product": svc_el.get("product") if svc_el is not None else None,
                    "version": svc_el.get("version") if svc_el is not None else None,
                    "banner": banner.strip() or None,
                })
        if ip:
            hosts.append({"ip": ip, "hostname": hostname, "mac": mac, "mac_vendor": mac_vendor,
                          "status": "active", "os_name": os_name, "os_confidence": os_confidence,
                          "ports": ports})
    return {"hosts": hosts}
