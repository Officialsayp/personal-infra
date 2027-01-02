# HOSTKEY: isolated Nginx runtime evidence — 2027-01-02

Tested source: 1c87881fe1e9d4e4f9572bb5c3162ca3be9abdee, exact renderer blob aa9848cb0c6333eb5bb5febecd1e6b88d774f75c. Baseline: production-config hashes from PR #50; Selectel RU fallback snapshots pinned in PR #50. The running production Nginx was NOT reloaded, changed or stopped.

## Result

**68/68 PASS** in a second, separately started Nginx instance on HOSTKEY UK (Ubuntu 26.04, installed modules). The first isolated syntax attempt revealed the distribution's module paths are relative to the runtime prefix; the second test resolved modules to their installed absolute paths and set every temporary data/log/pid directory to the disposable test root. This is a lab result, not live routing activation.

- Exact source profiles: main max apex and origin, WWW redirect, frontend apex and the two RU fallback wrappers, including original njs and header filters.
- Applied the pinned renderer to each reviewed max HTTPS site block individually, and the frontend conf/JS to apex and RU copies. All roots were rewritten to synthetic fixtures, all listeners to two fresh 127.0.0.1 ports, TLS to an ephemeral local certificate. No real data paths or TLS private keys referenced. Used the installed modules by absolute path and fixture ACME webroot.
- Both current and pool were populated with deliberately different bytes at the same path to test active-release priority; a separate old-only asset existed just in the pool. Actual deployed collision prevention remains the coordinator's job.
- All requests ordinary HTTP/1.1/TLS to explicit loopback SNI (curl --resolve, pinned ephemeral certificate, no proxy). No public DNS, Worker or real traffic was used.
- Only the child Nginx process was stopped, its temp directory fully removed. No live config install.

## Assertions

- PASS nginx config syntax
- PASS maxzolotoy.com old pooled GET
- PASS maxzolotoy.com robots parity
- PASS maxzolotoy.com security headers
- PASS maxzolotoy.com prefer active
- PASS maxzolotoy.com HEAD
- PASS maxzolotoy.com range
- PASS maxzolotoy.com bad range
- PASS maxzolotoy.com missing
- PASS maxzolotoy.com POST
- PASS maxzolotoy.com no pool escape
- PASS maxzolotoy.com markdown canonical
- PASS maxzolotoy.com ACME
- PASS origin.maxzolotoy.com old pooled GET
- PASS origin.maxzolotoy.com robots parity
- PASS origin.maxzolotoy.com security headers
- PASS origin.maxzolotoy.com prefer active
- PASS origin.maxzolotoy.com HEAD
- PASS origin.maxzolotoy.com range
- PASS origin.maxzolotoy.com bad range
- PASS origin.maxzolotoy.com missing
- PASS origin.maxzolotoy.com POST
- PASS origin.maxzolotoy.com no pool escape
- PASS origin.maxzolotoy.com markdown canonical
- PASS origin.maxzolotoy.com ACME
- PASS ru.maxzolotoy.com old pooled GET
- PASS ru.maxzolotoy.com robots parity
- PASS ru.maxzolotoy.com security headers
- PASS ru.maxzolotoy.com prefer active
- PASS ru.maxzolotoy.com HEAD
- PASS ru.maxzolotoy.com range
- PASS ru.maxzolotoy.com bad range
- PASS ru.maxzolotoy.com missing
- PASS ru.maxzolotoy.com POST
- PASS ru.maxzolotoy.com no pool escape
- PASS ru.maxzolotoy.com markdown canonical
- PASS ru.maxzolotoy.com ACME
- PASS zolotoy.dev pooled GET
- PASS zolotoy.dev robots parity
- PASS zolotoy.dev security headers
- PASS zolotoy.dev prefer active
- PASS zolotoy.dev HEAD
- PASS zolotoy.dev range ignored
- PASS zolotoy.dev gzip
- PASS zolotoy.dev nonJS pooled asset
- PASS zolotoy.dev missing
- PASS zolotoy.dev POST
- PASS zolotoy.dev no pool escape
- PASS zolotoy.dev markdown canonical
- PASS zolotoy.dev release
- PASS zolotoy.dev ACME
- PASS ru.zolotoy.dev pooled GET
- PASS ru.zolotoy.dev robots parity
- PASS ru.zolotoy.dev security headers
- PASS ru.zolotoy.dev prefer active
- PASS ru.zolotoy.dev HEAD
- PASS ru.zolotoy.dev range ignored
- PASS ru.zolotoy.dev gzip
- PASS ru.zolotoy.dev nonJS pooled asset
- PASS ru.zolotoy.dev missing
- PASS ru.zolotoy.dev POST
- PASS ru.zolotoy.dev no pool escape
- PASS ru.zolotoy.dev markdown canonical
- PASS ru.zolotoy.dev release
- PASS ru.zolotoy.dev ACME
- PASS WWW redirect
- PASS isolated nginx stopped
- PASS temporary directory cleanup

## Remaining production gate

Actual SSH restricted identities and known-hosts, live retention markers and asset-pool deployment/reconciliation, permission checks, end-to-end both-origin candidate stage/rollback and approved CI are NOT yet proven. Keep old and new release gates false. The 68 assertions do not prove zero downtime or client-side compatibility for every mutable route.
