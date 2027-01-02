# HOSTKEY: verified one-off public recovery capsule and local Restic rehearsal — 2027-01-02

Tested code: 82ef762b7353218d87b35929cb7ce48962ebec4e, exact capture module blob 7d81e59798ccbb0df4af69029200a2a9654e7229.

## Real capture and off-host readback

- Captured both active public release trees on HOSTKEY under the shared deployment locks. Exact SHA-256 aggregates matched both HOSTKEY and Selectel: Saypix 21 files 289781daa5443d6d4c745088a1bb9cc77441d07def3b6eae1103b1c42f061f36; frontend 120 files 9242139645c140b664b9d59d5d8b1631133359d3be529bef2382c3cbde6771cb.
- Verified all 148 manifest entries: 141 public site files, 4 exact current HOSTKEY Nginx configs and 3 pinned RU fallback configuration snapshots from PR #50. An independent second capture agreed byte-for-byte on the 145 common entries.
- Capsule SHA-256: 17315a5167460e0ee4f605141876494e7840bdd1715b7c4ef2d951134c0da191; size 727235 bytes. File saved to the owner's private Library, then independently downloaded and checked byte-for-byte against the captured original. No public sharing link.
- No TLS/private SSH/S3 keys, old Restic environment, health or medical data, access logs or account secrets. The sole temporary HOSTKEY copies were hash-verified and removed after transfer; temporary Gateway links expired.
- This is a one-off copy of public web recovery material, not continuous offsite backup or a full host image.

## Restic 0.18.1 real local round trip

On the actual HOSTKEY VPS, an isolated disposable local Restic repository was initialized using a synthetic one-use password (never reported), with no S3, no production service installation and no network endpoint. Captured the same public capsule in memory; ran backup --stdin, dump by exact snapshot ID, verified the extracted gzip byte-for-byte and all manifest entries, then check --read-data. Captured and retrieved SHA-256 were equal. Removed the disposable directory after success.

**PASS**: 148 files, same SHA, full local read-data integrity, cleanup. Actual S3 credentials, repository, bucket policies and production restore environment remain unverified. H2 real S3 retrieval and H6 ongoing offsite backups remain OPEN. Do not copy the existing broad Selectel credentials or old repository password to HOSTKEY.

Next: dedicated private bucket/identity within the owner's approved S3 budget, repository ID pin, independent recovery credentials, bounded trial and verified offsite restore. Keep the existing Selectel backup intact.
