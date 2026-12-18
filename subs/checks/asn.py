"""Optional CIDR to ASN data shared by name and egress checks."""
import ipaddress
import os
from pathlib import Path


def local_networks():
    path = os.getenv("SUBS_ASN_DB")
    if not path:
        return None
    entries = []
    try:
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            line = line.partition("#")[0].strip()
            if line:
                cidr, asn, *title = line.split()
                entries.append((ipaddress.ip_network(cidr), asn.upper(), " ".join(title)))
    except (OSError, ValueError):
        return []
    return sorted(entries, key=lambda row: -row[0].prefixlen)


def lookup_asn(entries, ip):
    address = ipaddress.ip_address(ip)
    for network, asn, title in entries:
        if address in network:
            return asn, title
    return "?", ""
