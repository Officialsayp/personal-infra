# Dual-origin static release — staged handoff (2027-01-02)

**English** · [Русский](README.ru.md)

Status: implementation and offline tests, **not installed on either production VPS**. Builds on the actual GeoEdge decision in PR #50, not the synthetic H3/H4 recovery lab (#49). The two public sites have exact current release parity. Old single-origin repository gates were observed disabled by the operator on 2027-01-02 (DIRECT_ORIGIN_DEPLOY_ENABLED=false and SELECTEL_PRODUCTION_DEPLOY_ENABLED=false). Keep them false. Do not enable the replacement gate until all admission checks below pass.

## Concrete integration

| Site repo | Existing file to replace with supplied template | Exact verified baseline |
|---|---|---|
| Officialsayp/maxzolotoy-com | .github/workflows/deploy-direct-origin.yml ← max-workflow.yml.template | 50dd546026be072cd76e5234576df3a290007d57 |
| Officialsayp/zolotoy-dev-frontend | .github/workflows/verify.yml ← front-verify.yml.template | 91b99a769221ac3f57fdd15f3a58e47d3f849293 |
| Officialsayp/zolotoy-dev-frontend | .github/workflows/deploy-selectel-production.yml ← front-deploy.yml.template | same |

Copy dual_origin.py as scripts/dual_origin.py in **each site repository** (not a cross-repo mutable download). Verify unchanged build/test/artifact handoff, locked action SHAs, workflow concurrency lane and main-tip checks. The build remains single, and both VPSs receive the exact same archive digest. The replacement deploy gate is **repository** variable DUAL_ORIGIN_DEPLOY_ENABLED; leave unset/false. In each repository create the separate environment dual-origin-production, main-only, with reviewer when available; the frontend called workflow reads its environment secrets at job level. Neither legacy deployment gate is re-enabled. Do not merge the site patches before an authorized CI budget/check and approved cutover.

Four independent deployment keys (one per site and host) in two separate environments; secrets in each are RU_SSH_KEY, RU_KNOWN_HOSTS, UK_SSH_KEY, UK_KNOWN_HOSTS. No key material in repository, chat, runner logs or artifacts. Known-hosts values contain the single independently confirmed ED25519 entry for that exact public IP. Never use ssh-keyscan alone as trust establishment. Existing local user names: deploy and zolotoyprod, no sudo. Fixed public host addresses are from the verified #50 topology.

## Server admission (not performed)

1. Record read-only baseline/current IDs and exact site-file hashes on both origins, local HTTPS/aliases and disk headroom. Resolve any legacy rollback-pending marker. Confirm actual retention script protects both new top-level symlinks dual-origin-previous and dual-origin-candidate, and that prune and deploy use the same persistent flock. Preserve existing retention and backups. If it does not, review the prune policy separately before deploying; no destructive cleanup.
2. Install root-owned, non-writable /usr/local/lib/dual-origin/dual_origin.py and two separately reviewed, hash-pinned upstream verifier copies named max-release.py and front-release.py in that directory. The helper validates expected verifier SHA-256 at runtime. See pins.json. The two deploy accounts cannot write the verifier, SSH authorized-key config, Nginx configs or each other's release directory. Install with Python 3.12+ and system curl; confirm no root/sudo grant.
3. Add new restricted forced-command keys in a **root-owned** SSH authorization file, one key for each account and origin. For example, on RU for account deploy:

       restrict,command="/usr/bin/python3 -B /usr/local/lib/dual-origin/dual_origin.py remote max ru" ssh-ed25519 <OWNER_GENERATED_PUBLIC_KEY>

   Use front for zolotoyprod and uk on UK. The SSH daemon must actually use a root-owned AuthorizedKeysFile for these two accounts, with forwarding/TTY/user rc disabled. Validate sshd -t, inspect effective Match policy, preserve existing admin session, then independently verify a new restricted key can only invoke the protocol (no arbitrary command, SCP/SFTP, port forwarding or sudo). Do not revoke old keys until the new credential path is proven; revoke obsolete *deployment* keys after approved cutover, retaining admin/Gateway/owner access. Secrets need to be provisioned directly into trusted GitHub environment settings, not copied from the old host.
4. Initialize the asset pool for each site under its existing deployment directory, reviewed paths only. render_asset_pool.py transforms an **offline copy** of the current reviewed Nginx profile; it writes stdout only. Apply max-conf to the current apex/origin include and separate RU fallback wrapper; apply front-conf/front-js to the main frontend profile and independently to its RU fallback copies. Compare before/after, ensure only protected asset paths can fall back, preserve headers, MIME, compression, redirects, noindex, canonical, Webroot ACME and default reject. Both .dev and .com require valid TLS. Test real Nginx syntax plus canary GET/HEAD/Range, path normalization, unknown paths, noindex, canonical Link, 404/405/416 and exact asset response bytes in an isolated profile before any graceful reload. Do not change DNS or Worker. Existing current assets must remain served when pool is empty. Stage operation adds only verified immutable public assets (no secrets) by exclusive staged files and atomic rename, fsync and collision rejection. No asset pool deletion/eviction. Protect disk budget (256 MiB/4096 entries, 100 MiB free reserve).
5. Rehearse unrelated synthetic/non-public deployments on disposable targets, then use an owner-approved **current exact release** (same site files, no new public content) first. Prove restricted SSH status, dual-stage, exact hash parity, actual loopback TLS and independent normal-DNS public probes, recovery from injected failure only in isolated lab, and retention markers. A no-op current release proves admission, not changed-asset handling; separately rehearse truly changed, distinct content-hashed assets with both old/new URLs reachable before both pointers flip. Gate stays false on any failure.
6. Only after all prior checks succeed and CI allowance is confirmed, enable DUAL_ORIGIN_DEPLOY_ENABLED in one repository at a time; deploy exact verified main artifact and monitor both origins, public UK/RU geographical routes and direct RU fallback. Retain old Selectel, live TLS and backup; no backend/SomaVitals/TeamSpeak changes.

## Transaction model and limits

Both origins are preflighted for the **same current release ID and exact digest**. A candidate is staged without changing current. Stage validates the same archive, materializes a distinct verified release, holds that site's existing deploy lock, persists journal and protective pointers. Before activation each origin actually serves the union of old/new asset paths by TLS. Same URL with different bytes, missing pool fallback, stale main, unsafe archive or disk exhaustion fails closed. Prior HTML can still retrieve its immutable assets after switching. Non-asset routes and mutable service-worker/CSS compatibility still require application-level review.

Only after both STAGED digests match does RU then UK activate. This is **not distributed atomic commit**: a small interval with different active HTML is possible; the pre-staged asset union mitigates mixed-release file loss. Each switch has durable intent before pointer change and fsync after; pinned smoke is repeated, including direct RU alias. Exact public sample bodies, release identity and WWW redirect are checked with ordinary DNS/TLS **before** marking COMMITTED. No automatic DNS changes or 5xx concealment. Both origins and phase are re-read after commit. An observed exception causes best-effort rollback of both; an uncertain SSH response is treated as unknown, not as command failure or success. Partial finalization can be undone only for that explicit latest transaction. No new deploy while either journal is unresolved or active IDs/hashes differ. A runner kill/network partition can leave divergent HTML, requiring recovery and alerting. Root disk rollback, malicious deploy account/CI runner, compromised host and globally unavailable origin are outside guarantees. The current Worker and hourly monitor are independent; alert immediately on confirmed divergence.

Recovery: use authorized restricted keys, no root access. Read both origin status records; if a transaction is unresolved or differs, record its explicit 64-hex transaction digest and current pointers. Restore the exact previous release on both via:

    python3 -B scripts/dual_origin.py recover max <TX_DIGEST> --confirm-rollback YES

Use front for frontend. Recovery refuses a different newer transaction or changed prior bytes. If a host is unreachable, keep deployment disabled and retain journal; no forced pointer deletion or blind rollback. GitHub's job cancellation may prevent automatic rollback; the next deployment will fail closed and the alert/operator must recover. If public verification fails after committed transaction, investigate routing/availability and explicitly decide whether to recover the matching transaction; do not blindly rerun production.

## Local verification performed

- Python 3.12: 13/13 synthetic protocol tests including staged-first, divergence, changed bytes, stale main, smoke and public edge failures, crash after pointer switch, lost SSH ACK in activation and commit, explicit recovery.
- 5/5 isolated local filesystem tests against exact pinned released verifier blobs (real tar materialization, verification, pointer switch under synthetic temporary directory; no network, no Nginx, no production). Pool collision/symlink and journal persistence tested.
- Six exact input offline transforms (max primary and RU fallback, frontend main conf/js and RU conf/js), both JS outputs parse under Node 24.24.0. No local Nginx or actionlint available; runtime verification remains required.
- Three workflow templates parse using PyYAML 6.0.3; new deploy/public bash snippets pass bash -n. Actual workflow jobs not run.

Re-run (from this directory; provide already fetched exact verifier copies outside Git):

    python3 -B test_dual_origin.py
    DUAL_MAX_VERIFIER=/secure/review/max-release.py DUAL_FRONT_VERIFIER=/secure/review/front-release.py python3 -B test_local_files.py

This package neither modifies actual site repositories nor deploys to hosts. Zero GitHub Actions requested. No billing/credentials changes by this package.
