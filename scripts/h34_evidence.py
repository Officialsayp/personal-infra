"""H4 evidence contract. Pure data validation, never opens a socket."""
from __future__ import annotations

import hashlib
import ipaddress

from review_certbot_systemd import PRODUCTION_CERT_NAMES

NEW, OLD, EDGE = "192.0.2.10", "192.0.2.11", "192.0.2.12"
RETIRED = "origin.zolotoy.dev"
HSTS = "max-age=604800"
CSP = "default-src 'self'"  # fixture only, NOT an assertion about production CSP


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build(say, frontend, ids, fingerprints):
    """Build exact synthetic contract from verified fixture bytes.

    A real H4 must bind separately reviewed IPs, baseline headers, certificate
    fingerprints, routes and body digests; this contract cannot certify it.
    """
    probes = {}

    def add(host, scheme, path, status, *, body=None, headers=None, method="GET", reject=False):
        key = f"{scheme}:{host}:{method}:{path}"
        if key in probes:
            raise ValueError("Duplicate probe")
        tls = scheme == "https"
        probes[key] = {
            "request": {"target_ip": NEW, "port": 443 if tls else 80,
                        "host": host, "host_header": host, "sni": host if tls else None,
                        "scheme": scheme, "path": path, "method": method,
                        "proxy": False, "follow_redirects": False,
                        "accept_encoding": "gzip" if (headers or {}).get("content-encoding") == "gzip" else "identity"},
            "result": {"peer_ip": NEW, "origin": "replacement-direct",
                       "tls": ("handshake-rejected" if reject else "verified") if tls else "not-used",
                       "certificate_sha256": fingerprints.get(host) if tls and not reject else None,
                       "hostname_verified": tls and not reject, "chain_verified": tls and not reject,
                       "tls_alert": "unrecognized_name" if reject else None,
                       "status": status, "headers": headers or {},
                       "decoded_body_sha256": sha(body) if body is not None else None},
        }

    def secure(extra=None):
        return {"strict-transport-security": HSTS, "content-security-policy": CSP, **(extra or {})}

    for host in PRODUCTION_CERT_NAMES:
        add(host, "http", "/.well-known/acme-challenge/synthetic-h34", 200,
            body=b"synthetic-h34\n")
        add(host, "http", "/en/?h34=1", 308,
            headers={"location": "https://" + ("maxzolotoy.com" if host == "www.maxzolotoy.com" else host) + "/en/?h34=1"})
    add("www.maxzolotoy.com", "https", "/en/?h34=1", 308,
        headers=secure({"location": "https://maxzolotoy.com/en/?h34=1"}))
    for host in ("maxzolotoy.com", "origin.maxzolotoy.com"):
        for lang in ("ru", "en"):
            add(host, "https", f"/{lang}/", 200, body=say[f"{lang}/index.html"],
                headers=secure({"x-robots-tag": "noindex"} if host.startswith("origin.") else {}))
            url = f"https://maxzolotoy.com/{lang}/index.md"
            for method in ("GET", "HEAD"):
                add(host, "https", f"/{lang}/index.md", 200,
                    method=method, body=say[f"{lang}/index.md"] if method == "GET" else None,
                    headers=secure({"content-type": "text/markdown", "link": f"<{url}>; rel=canonical"}))
        add(host, "https", "/llms.txt", 200, body=say["llms.txt"], headers=secure())
    for path, file in (("/", "index.html"), ("/ru/", "ru/index.html"),
                       ("/demo/", "demo/index.html"), ("/demo/deep", "demo/index.html"),
                       ("/demo/mockServiceWorker.js", "demo/mockServiceWorker.js"),
                       ("/llms.txt", "llms.txt"), ("/_release", "release-id.txt")):
        add("zolotoy.dev", "https", path, 200, body=frontend[file], headers=secure())
    add("zolotoy.dev", "https", "/_health", 200, body=b"ok\n", headers=secure())
    for path in ("index.md", "ru/index.md"):
        for method in ("GET", "HEAD"):
            add("zolotoy.dev", "https", "/" + path, 200, method=method,
                body=frontend[path] if method == "GET" else None,
                headers=secure({"content-type": "text/markdown",
                                "link": f"<https://zolotoy.dev/{path}>; rel=canonical"}))
    add("maxzolotoy.com", "https", "/assets/app.js", 200, body=say["assets/app.js"],
        headers=secure({"cache-control": "public, max-age=31536000, immutable",
                        "content-encoding": "gzip"}))
    add(RETIRED, "http", "/", 410)
    for host in (RETIRED, "unknown.invalid"):
        add(host, "https", "/", None, reject=True)
    return {"schema": 1, "scope": "synthetic-only", "release_ids": ids,
            "replacement_ip": NEW, "old_ip": OLD, "edge_ip": EDGE, "probes": probes,
            "live_pass": False}


def validate(contract, evidence):
    """Exact coverage and exact types/values; no live claim can pass here."""
    if contract.get("scope") != "synthetic-only" or contract.get("live_pass") is not False:
        raise ValueError("Only the synthetic contract is accepted")
    ips = [ipaddress.ip_address(contract[k]) for k in ("replacement_ip", "old_ip", "edge_ip")]
    if len(set(ips)) != 3 or str(ips[0]) != NEW:
        raise ValueError("Ambiguous origin")
    expected = {"schema": 1, "scope": "synthetic-only", "release_ids": contract["release_ids"],
                "observations": contract["probes"], "external_requests": 0, "live_pass": False}
    # Canonical JSON comparison in caller rejects Python bool/int equivalence.
    import json
    if json.dumps(evidence, sort_keys=True) != json.dumps(expected, sort_keys=True):
        raise ValueError("H4 evidence mismatch or missing probe")
    return {"synthetic_contract_pass": True, "probes": len(contract["probes"]), "live_pass": False}
