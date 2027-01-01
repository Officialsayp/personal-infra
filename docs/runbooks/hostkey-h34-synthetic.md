# HOSTKEY H3/H4 — offline synthetic transaction rehearsal

**English** · [Русский](hostkey-h34-synthetic.ru.md)

Delta to [#48](https://github.com/Officialsayp/personal-infra/pull/48) at
`53d2888602b52d3335e15ad93840ce876b16b936`. Owner reports H1 completed on
HOSTKEY UK 2/4/60 Ubuntu 26.04.1 x86_64; H2 actual 6 GB file-backed LUKS2/ext4
creation, close/reopen, piped crash-handler refusal and cleanup passed. Actual
independent S3 retrieval is **not accepted**. H0/H1/F2 and the existing
[H0–H7 runbook](hostkey-frankfurt-migration.md) stand unchanged.

## Boundary

[rehearse_h34.py](../../scripts/rehearse_h34.py) creates its own isolated,
unprivileged, mode-0700 temporary lab under canonical /var/tmp (may resolve to
/tmp). It rejects root, arbitrary live target paths, and production inputs.
Only synthetic archive bytes and freshly generated EC fake root/intermediate
CA and leaves are used; CA is never installed or trusted globally. Existing
`recovery_archive`, `recover_web_releases`, `stage_hostkey_extras`,
`restore_nginx.load_plan/assert_new_host/apply_reviewed` are reused. The last
uses a **structural-only validator in a disposable candidate**; this is not
nginx -t and does not change its real CLI or production guard. No real Nginx
syntax, listener, renewal, network, S3, DNS, service start or firewall validation.
A separate privileged production implementation and admission are required.

The IaC role/path model is represented by distinct synthetic archive uid/gid
(root=0, deploy=15001, zolotoyprod=15002); all actual lab files belong to the
unprivileged lab user, not real deploy accounts. Directory/file modes and
roles are checked, but privilege isolation between OS accounts is **not**
proved. No archive code, including smoke.py, is executed. Only the exact
pinned verifier code's local layout/hash functions run, never HTTP smoke.

## Run locally (no CI and no network in the lab)

Place the *already obtained* exact files in a private local directory PINS
with these names. Fetch/review the source outside the lab if necessary:

- `saypix-release.py`: [scripts/release.py](https://github.com/Officialsayp/maxzolotoy-com/blob/50dd546026be072cd76e5234576df3a290007d57/scripts/release.py),
  SHA-256 `2c85b1c3100cddb6a5a5fbd0aad4655f6b9890fe138c2a1e76b292becc9b0b01`.
- `production-remote.py`: [scripts/selectel/production-remote.py](https://github.com/Officialsayp/zolotoy-dev-frontend/blob/91b99a769221ac3f57fdd15f3a58e47d3f849293/scripts/selectel/production-remote.py),
  SHA-256 `be051404920c33441cc19c2c6d26bcf92998c3950d250cc3f69fa0697d914f1c`.
- `smoke.py`: [scripts/selectel/smoke.py](https://github.com/Officialsayp/zolotoy-dev-frontend/blob/91b99a769221ac3f57fdd15f3a58e47d3f849293/scripts/selectel/smoke.py),
  SHA-256 `edd10b8b1eef91c561d34c46cb841da21e288f122db4b9591baba5ed82627b03`.

Linux unprivileged user, Python 3, OpenSSL and Linux renameat2 with
RENAME_NOREPLACE required. Do not edit the generated manifest. Retain the
returned absolute LAB and manifest SHA in an independent private ledger.
The fixture is labelled synthetic, uses both exact requested IDs:
Saypix `50dd546026be072cd76e5234576df3a290007d57`, frontend
`91b99a769221ac3f57fdd15f3a58e47d3f849293-51239890474-1`.

```bash
python3 -B scripts/rehearse_h34.py prepare --verifiers "$PINS"
# Set LAB and SHA from its output, not from an unverified journal.
python3 -B scripts/rehearse_h34.py status --lab "$LAB" --manifest-sha "$SHA"
python3 -B scripts/rehearse_h34.py resume --lab "$LAB" --manifest-sha "$SHA"
# Repeat resume after a forward process death, with the same LAB and SHA.
# Explicit reverse operation (also resumes a previously interrupted rollback):
python3 -B scripts/rehearse_h34.py rollback --lab "$LAB" --manifest-sha "$SHA"
H34_PINNED_VERIFIERS="$PINS" python3 -B -m unittest discover -s tests -p test_h34_lab.py -v
```

The exact manifest seals host/machine identity, lab/root/stage dev+inode,
source archive/tree/sidecars, parent identities, fixed role/path moves,
original/new hashes/modes/inodes, and H4 contract. TLS fullchain is exact
leaf+intermediate, certificate/key public keys and exact DNS SAN match, and
OpenSSL verifies with only the fake CA. Four lineages each reconstruct cert,
chain, fullchain and privkey relative links; escape and cross-lineage reject.

22 atomic no-overwrite moves, first TLS, reviewed Nginx prior/new files,
both release trees and separate locks, then both relative current links.
Both pinned verifiers must pass before the first current and again before
the second. A half-installed release or half-published current is never
reported as live-ready. Intent and result are separately persisted by
fsync + atomic journal replacement; data and containing directories are
synced, and both endpoints are reconciled during resume. Explicit rollback
reverses the verified move prefix; an unmoved pending forward intent is
aborted. A completed rollback is terminal; no new forward transaction on
the same journal. Stale/ambiguous journals, altered bytes/modes/inodes,
unexpected siblings, symlink/hardlink, parent drift, or held lock refuse.
No overwrite or best-effort deletion of unexpected files. Keep the lab
private and single-writer: this cannot defend against a malicious same-UID
or privileged process rewriting the entire trusted lab/ledger, nor prove
storage hardware power-loss guarantees. Orphan journal temp files are
inert. Interrupted `prepare` has no actionable manifest and no live writes;
discard that dedicated synthetic lab after identifying it. On refusal do
not override the expected SHA or reconstruct the journal by hand.

## H4 evidence

[Contract generator and strict validator](../../scripts/h34_evidence.py)
writes immutable `LAB/source/h4-contract.json` during prepare. It uses
documentation-range fake addresses, exact direct IP/peer and port,
scheme/Host/SNI/path/method, no proxy/redirect following, verified TLS
fingerprint/SAN/chain or a specific handshake rejection, status, exact
headers (fixture HSTS/CSP, noindex, canonical, MIME, caching), redirects
including query, RU/EN and actual fixture body hashes, release ID,
ACME challenge, retired HTTP 410 and retired/unknown TLS reject. Old origin
and edge peer addresses are distinct and rejected. For gzip the expected
hash is of decoded bytes. No HTTP request occurs: the tests construct
explicit synthetic observations and reject missing/wrong evidence; the
result is never live PASS. `validate-evidence --lab "$LAB" --manifest-sha
"$SHA" --evidence "$LAB/evidence.json"` only after complete forward H3
validates that fixed private file. Do not publish fixture observations as
actual measurements.

For future H4, independently pin new/old/edge addresses, real certificates,
H0 headers and artifact hashes; collect actual direct endpoint requests with
SNI and Host, no proxy/no DNS cutover, using the existing production runbook
and separate owner consent. Preserve DNSSEC, HSTS and rollback. Real H2,
real ownership/permissions, real Nginx modules/config test, TLS lifecycle,
live H3/H4 and H5–H7 are still pending. No SomaVitals or medical data.
