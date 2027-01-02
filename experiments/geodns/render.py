#!/usr/bin/env python3
"""Render a PowerDNS GeoIP zone. Defaults are reserved test addresses only."""
import argparse
import ipaddress
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
LAB = ("geo.lab.test", "192.0.2.20", "198.51.100.20", "192.0.2.53", "198.51.100.53")

def render(policy, zone, uk, moscow, ns1, ns2, serial, *, live=False):
    if not isinstance(zone, str) or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+", zone) or len(zone) > 200:
        raise ValueError("invalid zone")
    if type(serial) is not int or not 1 <= serial <= 4294967295:
        raise ValueError("invalid SOA serial")
    addresses = [ipaddress.IPv4Address(x) for x in (uk, moscow, ns1, ns2)]
    if uk == moscow or ns1 == ns2:
        raise ValueError("distinct web origins and DNS servers are required")
    if live:
        if zone.endswith(".test") or not all(a.is_global and not a.is_multicast for a in addresses):
            raise ValueError("live requires global unicast addresses and a real zone")
    elif not zone.endswith(".test") or not all(any(a in ipaddress.IPv4Network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")) for a in addresses):
        raise ValueError("lab requires .test and TEST-NET addresses")
    codes = policy["uk_country_codes"]
    if policy["schema"] != 1 or policy["default"] != "moscow" or policy["ttl"] != 120:
        raise ValueError("unsupported policy")
    if not isinstance(codes, list) or not codes or any(not isinstance(c, str) or not re.fullmatch("[A-Z]{2}", c) for c in codes) or len(set(codes)) != len(codes) or {"RU", "CN", "IR", "KP", "SY", "BY", "ZZ"} & set(codes):
        raise ValueError("invalid or unsafe country policy")
    rec = {
        zone: [{"soa": f"ns1.{zone} hostmaster.{zone} {serial} 3600 600 86400 120"}, {"ns":f"ns1.{zone}"}, {"ns":f"ns2.{zone}"}],
        f"ns1.{zone}": [{"a":str(addresses[2])}],
        f"ns2.{zone}": [{"a":str(addresses[3])}],
        f"fallback.{zone}": [{"a":str(addresses[1])}],
    }
    rec.update({f"{c.lower()}.target.{zone}":[{"a":str(addresses[0])}] for c in sorted(codes)})
    return {"domains":[{"domain":zone,"ttl":120,"records":rec,"services":{f"route.{zone}":[f"%cc.target.{zone}",f"fallback.{zone}"]}}]}

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--policy", type=Path, default=HERE / "policy.json")
    p.add_argument("--serial", type=int, required=True)
    p.add_argument("--zone", default=LAB[0])
    p.add_argument("--uk", default=LAB[1])
    p.add_argument("--moscow", default=LAB[2])
    p.add_argument("--ns1", default=LAB[3])
    p.add_argument("--ns2", default=LAB[4])
    p.add_argument("--live", action="store_true", help="render real zone explicitly; does not deploy")
    a = p.parse_args()
    print(json.dumps(render(json.loads(a.policy.read_text()), a.zone,a.uk,a.moscow,a.ns1,a.ns2,a.serial,live=a.live),indent=2,sort_keys=True))

if __name__ == "__main__":
    main()
