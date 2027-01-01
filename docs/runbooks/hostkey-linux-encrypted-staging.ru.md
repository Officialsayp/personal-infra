# Linux-only H2: зашифрованная файловая область восстановления

[English](hostkey-linux-encrypted-staging.md) · **Русский**

02.01.2027, draft delta к [#48](https://github.com/Officialsayp/personal-infra/pull/48). Параметр цели: **UK**, HOSTKEY vm.v3-nano 2 vCPU/4 ГБ/60 ГБ, куплен и активен по сообщению владельца; Ubuntu 26.04 выбрана, фактические OS/arch и SSH host key ещё не подтверждены. CloudInit для заказа не поддерживается (сведения владельца); только ручная консоль/SSH. S3 остаётся Selectel ru-1. При подготовке не подключались к VPS/S3, не запускали CI, production не меняли. Заменяется только Linux-команда B этапа H2; F2 и остальные H0–H7 сохраняются.

## Допуск и модель угроз

Сначала владелец сверяет ED25519 fingerprint нового хоста вне SSH через консоль HOSTKEY, затем подключается по независимо закреплённому ключу в приватном **не записываемом интерактивном терминале**. Не вводить S3/LUKS secrets в чат, Gateway transcript, CLI arguments, скрипты, env files, shell history, clipboard logs, Git, CI или cloud-init. Подтвердить точные hostname/OS/arch, чистый replacement и отдельно разрешить локальные действия с пакетами/устройствами. Никаких параллельных privileged sessions, снимков провайдера и гибернации при открытом томе; swap и piped crash collection должны отсутствовать. Helper отключает обычные core dumps и отказывает при небезопасных условиях. Не отключать системные механизмы без разрешения; при нарушении условий STOP, отдельный review. LUKS защищает данные на диске при закрытом контейнере; не защищает от root, вредоносного ПО или провайдера/гипервизора при открытом госте. Единственный custodian — владелец, сильная уникальная парольная фраза хранится независимо в vault. Без unattended unlock/keyfile, fstab или постоянного mount service.

Выбрать один полностью выделенный файл 6 GiB в новом каноническом root:root 0700 parent в /var/tmp. Требуется минимум 16 GiB свободно на backing filesystem до allocation, минимум 10 GiB после и минимум 3 GiB usable в encrypted ext4 для ограниченного архива/extraction (existing caps 512 MiB compressed, 1 GiB expanded плюс sidecars/review). Тариф 60 GB не доказывает фактическое свободное место. Если места мало или файл sparse — STOP. Root disk не переразмечать и не форматировать. Создать в private mount namespace, чтобы чужие mount changes не распространялись, nodev,nosuid,noexec, root:root 0700, image 0600, staging dirs 0700/files 0600. Запрещены другие mount этого filesystem и вложенные mounts.

[Helper](../../scripts/rehearse_linux_encrypted.py) проверяет настоящий mount ID/device numbers, filesystem root/type/options/propagation, dm slave + kernel LUKS2 UUID, прямой loop backing file path/inode/device, отсутствие offset/size limit, filesystem UUID и owner/mode/capacity до retrieval. Удерживает mount через cwd от обычного unmount, повторно сверяет identity между этапами. Запрещены force/lazy unmount и параллельные root-изменения в namespace. Helper не доказывает надёжность гипервизора, не проверяет IAM credentials и не может автоматически закрыть mount после kill. Реальных LUKS/Restic-тестов здесь не проводилось; несовпадение вывода util-linux/cryptsetup — fail-closed compatibility gate, а не повод ослабить проверку.

## Точные шаги владельца — только на новом VPS после отдельного согласия

Prerequisites: проверенный root-capable terminal, exact reviewed clean root-controlled infra checkout, bash, Python3, cryptsetup, util-linux (losetup, lsblk, blkid, mount, unshare), e2fsprogs, restic. При отсутствии пакетов отдельно одобрить установку в H1; здесь автоматической установки нет. Приведённые команды исполнимы, но не выполнялись при подготовке. Зафиксировать приватно operator, UTC start/deadline, подтверждённый hostname, parent/image inode, loop, mapper, LUKS/ext4 UUID. Публично только redacted pass/fail/counts. Срок хранения не более 24 ч; выбрать меньший, закрывать mount до выхода из терминала, удалить image после разрешённого H3 consumption или expiry. Никакой unattended plaintext staging.

Из независимо аутентифицированного root terminal войти в private namespace. В новом shell запустить блок 2: ожидаемый hostname из проверенной консоли и reviewed infra SHA из передачи контекста. Никаких действий с устройством до проверок. Единственные targets форматирования — новый loop, привязанный к созданному regular file, затем именно его unlocked mapper; проверить вывод, вручную подтвердить cryptsetup prompt, STOP при несоответствии. Не подставлять /dev/sd*, /dev/vd*, /dev/nvme* или существующий mapper.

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

### 3 — точный набор, чтение без записи
Только после отдельного разрешения на запросы S3: владелец сверяет независимые credentials с необходимыми List/Get существующего recovery repository и точные свежие full snapshot/set с последними изменениями релизов/config/TLS исходного хоста. Не latest, реальные IDs не в командной строке. В скрытых интерактивных prompts вводятся snapshot/set и credentials; helper не доказывает IAM, свежесть snapshot или владельца. Используется существующее чтение --no-lock --no-cache, без записи S3. Если релизы изменились после 02.01, STOP и отдельно подтвердить новые IDs, не использовать старые вслепую.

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

Raw архив с TLS, приватная metadata и отчёты остаются внутри WORK/set и WORK. selected/web-payload — только публичный контент, selected/reviewed-config отдельно, sidecars отдельно. Ключи автоматически не извлекаются. Приватно сверить linux-review.json и selected/review.json: точные IDs, SHA/size/gzip, 11 baseline metadata rows, 4 Nginx configs, exact 2 frontend sidecars + manifest hashes/smoke hash. safe_to_install=false — ожидаемо. Архивный код не исполняется. При расхождении не повторять в существующую папку, не обходить проверку; закрыть и удалить неудачный stage.

### 4 — приватный review только после успеха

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

Требовать known_scope_checks_pass true, проверить все unresolved manual checks (код 0 означает лишь создание отчёта). Сверить metadata архива; только явно выбранные TLS/config/wrapper regular files, без glob/retired/полной распаковки. Все отчёты, приватные пути, TLS/secrets — только внутри encrypted filesystem. H3 — отдельный допуск; повторить gate перед использованием, далее существующие проверки релиза/TLS и install-команды. Не копировать secrets в public payload.

### 5 — обязательное закрытие, затем при необходимости открытие
При успехе и неуспехе закрыть до выхода из терминала. Не полагаться на set -e или cleanup helper для закрытия mapper. При любом сбое, в том числе в setup, по приватному ledger через проверенную root console сверить реально созданные image/loop/mapper/mount и закрыть только их; не использовать force/lazy unmount, не отсоединять неоднозначное устройство. При валидном mount штатный порядок:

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

При ошибке проверки/закрытия STOP, изоляция; владелец определяет holders и все mount namespaces, проверяет фактические UUID/device/inode и только тогда закрывает. Никакого fallback plaintext. После SIGKILL/reboot ручная проверка остатков до retry. Не передавать открытый stage и не делать provider snapshots. Владелец может хранить закрытый ciphertext до H3 или срока, открывать только при отдельном разрешении до expiry, из точного ledger без догадок о переменных; повторить шаг 1 и проверки root/host/OS/private session, восстановить массив CHECK из шага 2. Не повторять luksFormat/mkfs:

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

После согласованного использования, неуспеха или expiry закрыть как выше, проверить отсутствие mount во всех namespaces, mapper и loop; удалить только exact image и пустые каталоги:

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

Удаление файла не гарантирует secure erase у провайдера/в снапшотах. Passphrase не хранить рядом с ciphertext. Просроченный stage удалить, не открывать для install. Результат и UTC cleanup в приватный ledger. Никаких изменений старого Selectel, DNS, production или S3; при неуспехе H2 сохранить старый origin/backup/monitoring. H3–H7 остаются отдельными gate.

## Граница приёмки

Локальные тесты только synthetic: metadata/sidecar negative cases, без реального LUKS mount и Restic restore. Live gate ожидает проверку host key, actual Ubuntu 26.04 x86_64, места, реального поведения kernel/loop/cryptsetup, отсутствия активного swap/piped core handler, независимого read-only доступа/свежего набора, приватного review и подтверждённого закрытия. При любом отказе helper не меняет production; STOP до точечного разбора владельцем. F2 не повторять.
