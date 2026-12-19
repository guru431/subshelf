"""Optional CIDR to ASN data shared by name and egress checks."""
import ipaddress
import logging
import os
import re
from pathlib import Path

log = logging.getLogger(__name__)


def normalize_asn(value: str) -> str:
    if not re.fullmatch(r"AS[0-9]{1,10}", value.upper()):
        return ""
    number = int(value[2:])
    return f"AS{number}" if 1 <= number <= 4294967295 else ""


def local_networks():
    path = os.getenv("SUBS_ASN_DB")
    if not path:
        return None
    entries = []
    try:
        with Path(path).open("rb") as source:
            for number, raw in enumerate(source, 1):
                try:
                    line = raw.decode("utf-8").partition("#")[0].strip()
                    if not line:
                        continue
                    cidr, asn, *title = line.split()
                    asn = normalize_asn("AS" + asn if asn.isdecimal() else asn)
                    if not asn:
                        raise ValueError
                    entries.append((ipaddress.ip_network(cidr), asn, " ".join(title)))
                except ValueError:
                    log.warning("SUBS_ASN_DB: строка %d пропущена, проверьте CIDR и ASN", number)
    except OSError:
        log.warning("Не удалось прочитать SUBS_ASN_DB")
        return []
    return sorted(entries, key=lambda row: -row[0].prefixlen)


def lookup_asn(entries, ip):
    address = ipaddress.ip_address(ip)
    for network, asn, title in entries:
        if address in network:
            return asn, title
    return "?", ""
