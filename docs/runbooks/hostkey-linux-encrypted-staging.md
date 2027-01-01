# Linux-only H2: file-backed encrypted recovery staging

**English** · [Русский](hostkey-linux-encrypted-staging.ru.md)

2027-01-02, draft delta to [#48](https://github.com/Officialsayp/personal-infra/pull/48). Target parameter: **UK**, HOSTKEY vm.v3-nano 2 vCPU/4 GB/60 GB, purchased/active per owner, Ubuntu 26.04 selected, actual OS/arch and SSH host key not yet verified. CloudInit not supported for this order (owner evidence); manual console/SSH only. S3 remains Selectel ru-1. No remote access, S3 requests, CI or production changes in preparation. This replaces only Linux H2 command B; F2 and H0–H7 otherwise stand.

## Gate and threat model

Owner first verifies new-host ED25519 fingerprint out of band in HOSTKEY console, then connects through independently pinned SSH from a private **non-recorded interactive terminal**. Never enter S3 or LUKS secrets in chat, Gateway transcripts, scripts, CLI arguments, env files, shell history, clipboard logs, Git, CI or cloud-init. Owner confirms exact hostname/OS/architecture, empty replacement and separately approves local package/device actions. Check no concurrent privileged sessions, provider snapshots or hibernation while open, no active swap or piped crash collection; helper disables ordinary core dumps and refuses unsafe conditions. Do not silently disable system safeguards; if prerequisites fail, stop for separate owner review. LUKS protects at rest when closed; not against root, active malware or provider/hypervisor access to an unlocked guest. The owner is the only custodian and supplies a strong unique passphrase stored in an independent vault. No unattended unlock/keyfile, fstab or persistent mount service.

Choose one 6 GiB fully allocated file in a fresh root:root 0700 canonical /var/tmp parent. Require at least 16 GiB usable on backing filesystem before allocating, at least 10 GiB afterward and 3 GiB usable within encrypted ext4 for bounded archive/extraction (existing caps 512 MiB compressed, 1 GiB expanded plus duplicate sidecars/review). Checking 60 GB plan capacity is not proof of actual free space. If insufficient or image is sparse, stop. Do not resize or format the root disk. Create inside a private mount namespace so mount changes elsewhere do not propagate, mount nodev,nosuid,noexec, root:root 0700, image 0600, staging directories 0700/files 0600. No other mounts of this filesystem or nested mounts.

[Helper](../../scripts/rehearse_linux_encrypted.py) checks actual mount ID/device numbers, filesystem root/type/options/propagation, dm slave + kernel LUKS2 UUID, direct loop backing file path/inode/device, no offset/size limit, filesystem UUID and owner/mode/capacity before retrieval. It pins the mount by cwd against ordinary unmount and checks identity between phases. Do not force/lazy unmount or make concurrent root changes in the namespace. It cannot prove the hypervisor is trustworthy, enforce operator S3 IAM or automatically close a mount if killed. No runtime LUKS/Restic test has been performed here; mismatched util-linux/cryptsetup output is a fail-closed compatibility gate, not license to weaken verification.

## Owner steps — only after explicit approval on the new host

Prerequisites: verified root-capable terminal, exact reviewed clean root-controlled infra checkout, bash, Python3, cryptsetup, util-linux (losetup, lsblk, blkid, mount, unshare), e2fsprogs, restic. If missing, separately approve installation during H1; no automated package installation here. Commands are executable but not executed during preparation. Record operator, UTC start/deadline, confirmed hostname, parent/image inode, loop, mapper, LUKS and ext4 UUID privately. Public reporting only redacted pass/fail/counts. Retention deadline at most 24 h; choose shorter, close mount before leaving terminal, remove image after approved H3 consumption or expiry. No unattended plaintext staging.

Enter the private namespace from the independently authenticated root terminal. In the new shell run block 2, read the expected hostname from the independently verified console and the reviewed infra SHA from the handoff. No device action before the checks. The only formatting targets are a fresh loop bound to the new regular file, then its specific unlocked mapper; inspect output, manually confirm cryptsetup prompt, stop on any mismatch. Never substitute /dev/sd*, /dev/vd*, /dev/nvme* or an existing mapper.

### 1 — private root session
```bash
sudo unshare --mount --propagation private -- /bin/bash --noprofile --norc
```

### 2 — allocate and verify a NEW file-backed container
```bash
set +x
set +o history
unset HISTFILE
set -euo pipefail
umask 077
ulimit -c 0
test "$(id -u)" = 0
read -r -p 'Verified new hostname: ' HOST
test "$(hostname)" = "$HOST"
. /etc/os-release
test "$ID" = ubuntu
test "$VERSION_ID" = 26.04
test "$(uname -m)" = x86_64
test "$(wc -l < /proc/swaps)" = 1
test "$(cut -c1 /proc/sys/kernel/core_pattern)" != '|'
read -r -p 'Absolute trusted infra checkout: ' REPO
read -r -p 'Approved infra commit SHA: ' INFRA_SHA
test "$(git -C "$REPO" rev-parse HEAD)" = "$INFRA_SHA"
test -z "$(git -C "$REPO" status --porcelain --untracked-files=all)"
for tool in cryptsetup losetup lsblk blkid mount umount mkfs.ext4 fallocate restic python3 unshare; do
  command -v "$tool" >/dev/null
done
# Record exact host/volume evidence only in the owner's private ledger.
test "$(df -PB1 /var/tmp | awk 'NR==2 {print $4}')" -ge "$((16*1024*1024*1024))"
PARENT="$(realpath "$(mktemp -d /var/tmp/hostkey-recovery-XXXXXXXX)")"
MAP="$(basename "$PARENT")"
IMG="$PARENT/stage.img"
MOUNT="$PARENT/mount"
DEV="/dev/mapper/$MAP"
test ! -e "$DEV"
test ! -L "$DEV"
mkdir -m 0700 "$MOUNT"
(set -C; : > "$IMG")
fallocate -l 6G "$IMG"
chmod 0600 "$IMG"
test "$(stat -c '%u:%g:%a:%h' "$IMG")" = '0:0:600:1'
test "$(df -PB1 "$PARENT" | awk 'NR==2 {print $4}')" -ge "$((10*1024*1024*1024))"
INO="$(stat -c %i "$IMG")"
LOOP="$(losetup --find --show --nooverlap "$IMG")"
[[ "$LOOP" =~ ^/dev/loop[0-9]+$ ]]
test "$(losetup --list --noheadings --raw --output BACK-FILE "$LOOP")" = "$IMG"
test "$(losetup --list --noheadings --raw --output BACK-INO "$LOOP")" = "$INO"
test "$(losetup --list --noheadings --raw --output OFFSET,SIZELIMIT "$LOOP")" = '0 0'
test -z "$(ls -A "/sys/class/block/$(basename "$LOOP")/holders")"
test "$(lsblk -dn -o MAJ:MIN "$LOOP")" != "$(findmnt -n -o MAJ:MIN /)"
if blkid -p "$LOOP" >/dev/null 2>&1; then exit 1; else test "$?" = 2; fi
# ONLY this new verified loop; hidden passphrase in trusted tty, no keyfile.
cryptsetup luksFormat --type luks2 "$LOOP"
cryptsetup open "$LOOP" "$MAP"
LUKS_UUID="$(cryptsetup luksUUID "$LOOP")"
test "$(cryptsetup status "$MAP" | awk '$1=="type:" {print $2}')" = LUKS2
test "$(cryptsetup status "$MAP" | awk '$1=="device:" {print $2}')" = "$LOOP"
test "$(lsblk -dn -o TYPE "$DEV")" = crypt
test "$(lsblk -dn -o MAJ:MIN "$DEV")" != "$(findmnt -n -o MAJ:MIN /)"
if blkid -p "$DEV" >/dev/null 2>&1; then exit 1; else test "$?" = 2; fi
# ONLY the newly created mapper, never physical/root disk.
mkfs.ext4 -m 0 "$DEV"
FS_UUID="$(blkid -p -s UUID -o value "$DEV")"
mount -o rw,nodev,nosuid,noexec "$DEV" "$MOUNT"
chmod 0700 "$MOUNT"
CHECK=(python3 -B "$REPO/scripts/rehearse_linux_encrypted.py"
  --parent "$PARENT" --luks-uuid "$LUKS_UUID" --fs-uuid "$FS_UUID" --hostname "$HOST")
"${CHECK[@]}" --check-only
```

### 3 — exact set, read-only retrieval
Only after separate S3 approval: owner verifies independent credentials restricted to necessary List/Get on the existing recovery repository and confirms exact fresh full snapshot and set name against the most recent source release/config/TLS changes. No latest, no real IDs in commands. Hidden terminal prompts accept the exact snapshot/set and credentials; the helper cannot prove IAM, snapshot age or ownership. Existing retrieval uses --no-lock --no-cache, no S3 writes. If current releases changed since 02 January, stop and supply independently confirmed updated IDs, not blindly reuse these.

```bash
EXPIRES="$(date -u -d '+23 hours' +%Y-%m-%dT%H:%M:%SZ)"
# Record UTC deadline and operator in private ledger; recheck current IDs if source changed.
if "${CHECK[@]}" --expires-utc "$EXPIRES" \
  --saypix-release 50dd546026be072cd76e5234576df3a290007d57 \
  --frontend-release 91b99a769221ac3f57fdd15f3a58e47d3f849293-51239890474-1 \
  --acknowledge-sensitive-data --confirm-read-only-s3; then
  WORK="$MOUNT/work"
  printf '%s\n' 'H2 staged; review privately before any H3 operation'
else
  printf '%s\n' 'STOP: no H3; perform closure below'
fi
```

All raw files (including TLS-bearing archive), private metadata and logs remain inside WORK/set and private WORK; selected/web-payload is public content only, selected/reviewed-config is separate, sidecars are separate. No keys extracted automatically. Inspect linux-review.json and selected/review.json privately; require exact IDs, SHA/size/gzip, 11 baseline metadata rows, four nginx files, exact two frontend sidecars and manifest hashes/smoke hash. safe_to_install=false is expected. No executable from the archive runs. On mismatch, no retry into existing work, no override; close and dispose of the failed stage.

### 4 — private review only after success

```bash
"${CHECK[@]}" --check-only
test -d "$WORK"
test "$(realpath "$WORK")" = "$MOUNT/work"
test "$(date -u +%s)" -lt "$(date -u -d "$EXPIRES" +%s)"
python3 -B "$REPO/scripts/review_certbot_systemd.py" "$WORK/set" \
  --production-only > "$WORK/certbot-review.json"
python3 -B "$REPO/scripts/review_backup_wrappers.py" "$WORK/set" \
  > "$WORK/wrappers-review.json"
# Only after owner reviews and creates private JSON exact path list inside WORK:
# python3 -B "$REPO/scripts/stage_hostkey_extras.py" "$WORK/set" \
#   --stage-dir "$WORK/extras" --paths-file "$WORK/reviewed-paths.json" \
#   --acknowledge-sensitive-data
```

Require known_scope_checks_pass true and review all unresolved manual checks (exit zero only produces reports). Review archived path metadata; explicitly selected TLS/config/wrapper files only, no globs/retired files, no whole archive extraction. Keep reports, private paths and all TLS/secrets on the encrypted filesystem. H3 remains a separate approved operation; recheck gate before consumption and follow the existing release/TLS validation and install commands. Do not copy any secret to the public payload.

### 5 — mandatory closure, then optional reopen
For success or failure close before leaving the terminal. Do not rely on set -e or helper cleanup to close the mapper. On any failure, including setup interruption, use private ledger and verified root console to inspect actual image/loop/mapping/mount identity and close only objects created for this attempt; never force/lazy unmount or detach an ambiguous device. If a valid mount exists, the normal closure sequence is:

```bash
cd /
"${CHECK[@]}" --check-only
sync -f "$MOUNT"
umount "$MOUNT"
if mountpoint -q "$MOUNT"; then exit 1; fi
cryptsetup close "$MAP"
losetup -d "$LOOP"
test ! -e "$DEV"
test ! -L "$DEV"
test -z "$(losetup -j "$IMG")"
```

If verification or closure fails, stop/isolate; owner identifies holders and all namespaces, verifies actual UUID/device/inode, then closes safely. No automated fallback to plaintext. If killed/rebooted, manually check remnants before retrying. Do not share unlocked staging or take snapshots. The named owner may retain the closed ciphertext until H3 or deadline, then reopen only after separate permission and before expiry, using the exact ledger rather than guessing variables; run step 1 and repeat root/host/OS/private session checks, reconstruct CHECK from step 2. Never repeat luksFormat or mkfs:

```bash
# Restore ledger variables and CHECK array in a new private namespace as in step 1.
test "$(date -u +%s)" -lt "$(date -u -d "$EXPIRES" +%s)"
test "$(stat -c '%u:%g:%a:%h:%i' "$IMG")" = "0:0:600:1:$INO"
test "$(realpath "$IMG")" = "$IMG"
test ! -e "$DEV"
test ! -L "$DEV"
test -z "$(losetup -j "$IMG")"
LOOP="$(losetup --find --show --nooverlap "$IMG")"
[[ "$LOOP" =~ ^/dev/loop[0-9]+$ ]]
test "$(losetup --list --noheadings --raw --output BACK-FILE "$LOOP")" = "$IMG"
test "$(losetup --list --noheadings --raw --output BACK-INO "$LOOP")" = "$INO"
test "$(cryptsetup luksUUID "$LOOP")" = "$LUKS_UUID"
cryptsetup open "$LOOP" "$MAP"
test "$(blkid -p -s UUID -o value "$DEV")" = "$FS_UUID"
mount -o rw,nodev,nosuid,noexec "$DEV" "$MOUNT"
"${CHECK[@]}" --check-only
WORK="$MOUNT/work"
```

After authorized consumption, failed stage or expiry, close as above, verify no mounts in any namespace, no mapping and no loop, then remove the exact image and empty directories only:

```bash
# As verified root, only after closure in ALL namespaces:
test "$(stat -c '%u:%g:%a:%h:%i' "$IMG")" = "0:0:600:1:$INO"
test "$(realpath "$IMG")" = "$IMG"
test ! -e "$DEV"
test ! -L "$DEV"
test -z "$(losetup -j "$IMG")"
if mountpoint -q "$MOUNT"; then exit 1; fi
rm -- "$IMG"
rmdir "$MOUNT" "$PARENT"
```

No promise of secure erase from provider storage/snapshots; never retain the passphrase with ciphertext. If expired, discard, never reopen for installation. Cleanup outcome and time go in private owner ledger. No changes on old Selectel, DNS, production or S3; if H2 fails keep original origin and existing backup/monitoring. H3–H7 retain their independent gates.

## Acceptance boundary

Local tests are synthetic only: metadata and sidecar failure cases, no real LUKS mount or Restic restore. Live gate pending host key, actual Ubuntu 26.04 x86_64, available space, verified kernel/loop/cryptsetup behavior, no swap/piped core handler, independent read-only identity and fresh set, successful private review and confirmed closure. If any gate fails this helper makes no production changes; stop for targeted owner review. No F2 repetition.
