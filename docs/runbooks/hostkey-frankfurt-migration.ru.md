# Замена Selectel → HOSTKEY Frankfurt: пакет допуска

[English](hostkey-frankfurt-migration.md) · **Русский**

**PREPARED, NOT EXECUTED**, 2027-01-01. Цель владельца: Frankfurt vm.v3-nano, 2 vCPU/4 GB/60 GB NVMe, Ubuntu 26.04 x86_64 предпочтительно. Selectel дорожает 13.01.2027 с 200 до 700 ₽/мес (сообщение владельца). IP/заказ/свежий снимок не предоставлены. Не изменять production, DNS, S3, серверы, secrets, monitoring, billing, не запускать CI без отдельного согласия; каждый gate ниже требует допуска на соответствующие внешние изменения. Не переносить SomaVitals, его API/БД/данные/ключи и staging; отдельный контур. F2 локально принят на ARM64/x86_64 11.12.2026 (#33), не повторять.

Источники: [portable migration](portable-vps-migration.ru.md), [F2](independent-recovery-rehearsal.ru.md), [bootstrap](web-vps-bootstrap.ru.md), [acceptance](operational-acceptance.ru.md), [проверка провайдеров](operational-provider-recheck-2026-12-11.ru.md), [backups](../backups.ru.md), [rollback](rollback.ru.md). Свежие verified live evidence имеют приоритет над датированными наблюдениями.

## H0 — инвентарь и freeze

Проверено read-only через GitHub 01.01.2027 (не live SSH/DNS):
- Infra main [9bdfb0f4a2ca3eb5a2175947791093cb64335c87](https://github.com/Officialsayp/personal-infra/commit/9bdfb0f4a2ca3eb5a2175947791093cb64335c87), tree ae8da806bfd233614d97276990b62f1fd785313e. [11-file digest/metadata baseline](../../inventory/web-vps-drift.json).
- Saypix main [50dd546026be072cd76e5234576df3a290007d57](https://github.com/Officialsayp/maxzolotoy-com/commit/50dd546026be072cd76e5234576df3a290007d57), [run 51193900999](https://github.com/Officialsayp/maxzolotoy-com/actions/runs/51193900999): verify и deploy success, public smoke success. API этого run возвращает 0 artifacts (7-day retention), не полагаться на старый artifact.
- Frontend main [91b99a769221ac3f57fdd15f3a58e47d3f849293](https://github.com/Officialsayp/zolotoy-dev-frontend/commit/91b99a769221ac3f57fdd15f3a58e47d3f849293), [run 51239890474](https://github.com/Officialsayp/zolotoy-dev-frontend/actions/runs/51239890474): verify, nginx-profile, actual deploy success. [Artifact 17622999151](https://github.com/Officialsayp/zolotoy-dev-frontend/actions/runs/51239890474/artifacts/17622999151) selectel-production-91b99a769221ac3f57fdd15f3a58e47d3f849293-51239890474-1, expired=false, expires 2027-01-06T03:49:37Z, GitHub artifact digest sha256:376579cc871f6c329a968d8a28b4c08b0d254e103add5dfcb38468e8cc33f79b. Это outer artifact digest, не inner release.tar.gz. Metadata не доказывает скачивание или содержимое; первичен свежий Recovery Set.
- Датированные evidence 10–12.12: Nginx enabled/active, четыре отдельные Let's Encrypt lineages maxzolotoy.com, www.maxzolotoy.com (308), origin.maxzolotoy.com (noindex), zolotoy.dev. TLS expiry 11.03.2027 UTC, controlled renewal/reload PASS. HSTS phase 1 max-age=604800 без includeSubDomains/preload, CSP сохранён; DNSSEC обеих зон active. Последний записанный IPv4 135.106.186.27, A TTL 300, global IPv6/AAAA не наблюдалось. НЕ текущий замер.
- Saypix RU/EN: `/var/www/maxzolotoy/releases/<40hex>/`, current → `releases/<40hex>`, deploy:deploy, releases/.deploy-maxzolotoy.lock.
- Zolotoy mock-first RU/EN: `/var/www/zolotoy-dev-production/releases/<SHA>-<run>-<attempt>/site`, current → `releases/<ID>/site`, zolotoyprod:zolotoyprod, releases/.deploy-production.lock. Соседние manifest.json и smoke.py требуются production-remote.py для verify_release/rollback; F2 public payload их НЕ извлекает. Восстановить exact archive sidecars, не регенерировать. Backend order not-deployed, auth/notification/shortener planned; Docker отсутствовал, не устанавливать. Не менять demo mock mode/Worker/routes.
- TCP 22,80,443, systemd Nginx/Certbot, Chrony/Rsyslog/AppArmor/UFW. Active timers certbot, maxzolotoy-offsite-backup, maxzolotoy-restic-check, maxzolotoy-recovery-health, site-releases-prune. Caddy/caddy-api, legacy zolotoy-dev-certificate/lego, maxzolotoy-config-backup и maxzolotoy-release-cleanup disabled. F3: site-recovery.py требует etc/caddy + var/lib/caddy, исторический rollback также зависит от Caddy. Сохранять на старом host; новый host — reviewed необходимое состояние/пакет с отключёнными services, не включать lego. Не восстанавливать retired origin.zolotoy.dev, zolotoydeploy, /var/www/zolotoy-dev или сертификат/DNS; сохранить HTTP 410/TLS reject.
- 8 HTTPS monitors + VPS Recovery Health (9/15), контакты email/Telegram; точные URL в [observability](../observability.ru.md). Restic Selectel S3 ru-1, daily backup, weekly full check, tag site-recovery-v1, 14 local sets. D2 versioning enabled, Object Lock off, keys имеют DeleteObjectVersion; усиление IAM отложено, не менять IAM/retention. GitHub не заменяет S3.

До начала owner получает read-only old-host inventory: current links/IDs, deterministic file hashes/bytes, nginx -t/modules/includes, 11 drift rows, cert SAN/serial/expiry, service/timer states/latest results; exact snapshot/set/time и backup/check success; актуальные GitHub env flags, running/queued deploys; Cloudflare record IDs A/AAAA/CNAME/proxy/TTL, DNSSEC DS/DNSKEY, monitor state. Сохранить private without keys. Не запускать вручную backup/check без отдельного согласия; дождаться штатного свежего набора. Не считать run success доказательством нынешнего current. Для final recovery freeze отдельно разрешить отключение обоих deploy flags, дождаться всех in-flight jobs; повторно сверить current перед DNS. Если drift — STOP, не менять baseline вслепую.

## H1 — чистый HOSTKEY и доступ

[HOSTKEY Germany](https://hostkey.com/vps/germany/), [order](https://hostkey.com/documentation/server_order/site_server_order/), [SSH/console](https://hostkey.com/documentation/technical/connection/ssh_server_connection/) описывают KVM/HTML5 console, ISO reinstall, public SSH key; [Ubuntu page](https://hostkey.com/vps/ubuntu/) перечисляет 22.04/24.04, 26.04 на конкретном заказе не подтверждён. Проверить image; если нет 26.04, ISO только при поддержке и согласии, иначе STOP для OS-specific package review. Не ослаблять guard в IaC. Не клонировать disk image/machine-id/SSH host private keys/netplan/cloud-init/старые UID/GID/firewall rules.

В console проверить hostname/IP, OS/arch, disks (архив + staging + релизы и запас), time/NTP, no existing pointers. Новый ED25519 fingerprint проверить по console, pin independently verified known_hosts; не принимать ssh-keyscan blindly. Создать owner admin с отдельным public key/sudo; проверить второе подключение и console recovery ДО отключения password/root SSH. Сверить effective sshd -T, ssh.socket/cloud-init/hardening, sshd -t и reload только после проверки. Отдельный gateway-audit identity/group без sudo если нужен. Не переносить old authorized_keys.

Если provider firewall доступен, изначально TCP22 owner/Gateway, 80/443 только approved smoke source. Иначе UFW/nftables гостя: allow owner до enable, console и второй login; deny other inbound/forward, allow essential DNS/NTP/HTTPS/SSH egress. Перед CI учесть динамические IP GitHub-hosted runners ([GitHub guidance](https://docs.github.com/en/actions/how-tos/troubleshoot-workflows)); историческая C1 широкой TCP22 key-only, без root/password и deploy sudo, допустима только after owner approval. Static egress/tunnel — отдельная проверка, не ломать CI случайным allowlist. TCP80/443 public только после preflight. Нет global IPv6 — не добавлять AAAA; удалить только реально устаревшие AAAA в approved cutover с rollback export. Не выключать IPv6 вслепую; если listen [::] ломает nginx -t, отдельный reviewed delta. Проверить owner access из нужной сети; доступ и latency из РФ не гарантированы.

Использовать существующий [IaC](../../iac/web-baseline.yml), Ubuntu 26.04 x86_64 only. Проверить private inventory исключительно на replacement; first check-mode затем отдельное согласие apply, package apt policy_rc_d suppress starts, проверить modules njs/headers-more/stream, distribution links, Chrony conflict, SSH/service listeners. Не размещать БД, Docker. Команды A.

## H2 — свежий независимый Recovery Set

Owner подтверждает full 64hex snapshot ID, exact Recovery Set timestamp/name, snapshot после последнего изменения сайта/config/TLS, соответствие actual current обоих сайтов и реальный возраст (RPO, не гарантированные 24h). Не latest и не датированный принятый 10.12 набор. Независимые S3 credentials/password вне исходного хоста, предпочтительно существующий recovery-only route. [Mac access](independent-macos-restic-restore.ru.md) применяет --no-lock --no-cache, ru-1. Без S3 writes/locks. Не раскрывать IDs/URLs/keys в Git/чат/CI. Если свежий набор не подтверждён, ждать routine backup; STOP.

Обязательная encrypted storage: FileVault Mac или подтверждённый encrypted volume на replacement (LUKS или проверенный эквивалент); provider defaults не доказательство. Raw archive содержит TLS keys. Новая canonical 0700 work dir, umask077, private terminal no tracing. При отсутствии encrypted staging — STOP; допускается stage публичных payloads на Mac + защищённый pinned SSH transfer, TLS/secret boundary отдельно. Использовать helper retrieve_four из rehearsal (online CLI Mac-only намеренно удаляет stage; не обходить это молча), команды B. Отчёт: SHA/size/GZIP pass, matching 11 baseline files + four nginx plan, both release IDs actual, zero symlinks. Если mismatch, STOP/review source separately, не подавлять strict guard. Certbot/systemd known_scope_checks_pass true (exit 0 лишь output report); unresolved_manual_reviews и wrappers проверить. safe_to_install=false корректно. F2 не повторять целиком.

Новый [stage_hostkey_extras.py](../../scripts/stage_hostkey_extras.py) извлекает exact frontend manifest.json/smoke.py и только явно выбранные additional regular files; never follow archive symlinks or install. Owner privately examines tar metadata, prepares JSON list exact reviewed relative paths (no globs); no retired, SSH/private host keys, root env, heartbeat URL. Дополнительный stage: review.json с archive SHA, per-file SHA, original uid/gid/mode, safe_to_install=false; проверить source/content/dependencies/rights. Не публиковать private report. Если требуемый path вне allowlist — STOP для минимального reviewed expansion, не raw tar -x /.

## H3 — TLS/Nginx и оба релиза

TLS до restore_nginx --apply (внутри nginx -t). Только planned migration без compromise и отдельное сoгласие: select exact four Certbot lineages' regular certN.pem/chainN.pem/fullchainN.pem/privkeyN.pem по reviewed archive live link targets, `renewal/<name>.conf`, необходимые ACME account regulars и hook etc/letsencrypt/renewal-hooks/deploy/20-nginx-reload. Сверить effective webroot /var/lib/letsencrypt, создать .well-known/acme-challenge root-owned Nginx-readable. Никаких archive links; recreate `live/<name>/{cert,chain,fullchain,privkey}.pem` → `../../archive/<same-name>/<file>N.pem` только после проверки same-lineage index, regular target and no symlink parents. Root-owned private directories 0700, keys/accounts 0600, certs readable только по необходимости; validate SHA+metadata, SAN hostname, expiry, trust chain, cert/key public-part hash match, serial. Не копировать старые package-managed certbot units. При missing/expired/compromised TLS — STOP, separate approved DNS-01 issuance/rotation; не force-renew до DNS, не использовать -k. [Certbot/systemd](certbot-systemd-recovery.ru.md).

Проверить default sites-enabled, includes, distribution mime.types, modules-enabled package links, отсутствуют лишние vhosts/unknown proxy. Restore four reviewed Nginx configs root:root 0644 using restore_nginx (exact hostname guard, root-only journal, no reload) ДО current pointers. Package module links воссоздать установкой, не archive. Если nginx -t failure STOP; pre-pointer journal rollback. [Nginx restore](nginx-reviewed-restore.ru.md), команды C.

Затем новые exact release IDs из selected/review.json; release roots must not exist, no current/pending; frontend sidecars adjacent to site, not inside. Copy verified public payload into fresh target, compare every byte, metadata separately; named deploy identities dirs0755/files0644, no symlinks. Validate actual frontend manifest via pinned production-remote.py verify_release(... mandatory_machine=True) including hashes and smoke.py digest; no regenerate; validate Saypix layout via pinned release.py tree_files/validate_layout. Create new locks as named owners mode0600, relative current pointers only after verification, nginx -t and separate approval start. Check both targets readlink -f; exact source and paths, nginx service active/enabled, no retired pointer. Команды D.

## H4 — безопасный smoke без DNS cutover

Reuse pinned local production smoke functions, --resolve loopback 127.0.0.1 and trusted TLS: exact release bytes, RU/EN, www 308 query, origin noindex, demo deep route/MSW, /_health, frontend /_release, llms.txt, Markdown GET/HEAD/MIME/canonical, immutable asset cache. Separate owner workstation direct IPv4 via curl --resolve with verified chain and SNI all four, check status/Location/headers/HSTS and CSP against H0 (no reduction), compare actual content bytes. Inspect gzip of real initial JS/CSS asset with Accept-Encoding:gzip and compare decoded SHA; no guessed asset path. Test ACME token with temporary nonsecret file in new webroot, HTTP challenge 200 exact marker on four names then remove; HTTP redirects, retired HTTP 410 (expect status), unknown/retired handshake reject (not merely name mismatch). No -k and no follow redirect without resolving every hostname to NEW_IP. Public DNS/hosts unchanged; don't count 200 from old host. Команды E. Freeze maintained.

## H5 — deploy keys, systemd, backup readiness

Two NEW independent ED25519 deploy keypairs, one for deploy and one zolotoyprod, private key owner → respective GitHub Environment only, public keys on new host ~/.ssh/authorized_keys (dir0700/file0600, identity ownership, restrict/no forwarding/no PTY; forced-command only if proven compatible with stdin/remote Python/scp). Test SSH BatchMode/IdentitiesOnly/StrictHostKeyChecking=yes pinned NEW_IP, no sudo and no sibling write, provider firewall CI reachable. No old host keys or owner key reuse. Owner keeps old deploy key/host fingerprint for rollback outside GitHub; if unavailable arrange old deploy recovery before repoint, else STOP.

[Saypix workflow](https://github.com/Officialsayp/maxzolotoy-com/blob/50dd546026be072cd76e5234576df3a290007d57/.github/workflows/deploy-direct-origin.yml): environment direct-origin, DIRECT_ORIGIN_DEPLOY_ENABLED, VPS_HOST/VPS_USER/VPS_SSH_KEY/VPS_KNOWN_HOSTS, VPS_ORIGIN_HOST remains origin.maxzolotoy.com. Deploy only push main with flag true; workflow_dispatch verify-only. Real deployment after DNS because final smoke public. First hosted test requires separately approved normal main push; do not generate empty push or rerun expired run here.
[Frontend caller](https://github.com/Officialsayp/zolotoy-dev-frontend/blob/91b99a769221ac3f57fdd15f3a58e47d3f849293/.github/workflows/verify.yml) → [reusable deploy](https://github.com/Officialsayp/zolotoy-dev-frontend/blob/91b99a769221ac3f57fdd15f3a58e47d3f849293/.github/workflows/deploy-selectel-production.yml): environment selectel-production (retain historical name), SELECTEL_PRODUCTION_DEPLOY_ENABLED, VPS_PRODUCTION_HOST/VPS_PRODUCTION_USER/VPS_PRODUCTION_SSH_KEY/VPS_PRODUCTION_KNOWN_HOSTS. Main push or workflow_dispatch main publish_production=true. Both exact artifact identity/digest/archive SHA and atomic rollback. Keep env main restrictions/in-place source workflows; don't change secrets/flags until approved H6 (freeze disables flags, drains running jobs before final snapshot). Check rollback-pending/.incoming, no deletion to retry.

[Wrappers](restic-wrapper-dependency-review.ru.md), [recovery health](recovery-health.ru.md), [retention](release-retention-audit.ru.md). Review exact archived root-owned maxzolotoy-offsite-backup, maxzolotoy-restic-check, site-recovery.py, unit/timer/drop-ins; actual ExecStart/paths, both deployment locks, BASE_PATHS incl /etc/caddy /var/lib/caddy and /var/backups/maxzolotoy /var/backups/zolotoy-dev-production. Retain required Caddy state after review and named ownership, apt install only suppressed service starts, disable caddy.service/caddy-api.service; preserve legacy on old host, do not clean lego/retired backup history; no enabling either. If incompatible, STOP review backup/rollback contract, never dummy paths just to pass. Prune script ExecStart may require one additional exact path; review before adding, do not restore staging just to satisfy it. Recreate needed root-only backup/state directories according to wrapper. Secret /root/.config/restic/maxzolotoy.env root:root 0600 independent private vault only. No copying old successful status, no secrets in PR. Check SHA/modes/shell syntax/py_compile without execution, systemd-analyze verify and daemon-reload on new host only. root:gateway-audit /var/lib/site-recovery-health 0750, health.json 0640, /var/lib/site-recovery root-only; reference scripts/units as listed in recovery-health. Separate LoadCredential /root/.config/hetrixtools/recovery-heartbeat.curl root 0600, no OnSuccess drop-in activation until genuine backup/check. Retention timer off through H7; verify protects current/pending and missing retired paths, dry-run separately, no deletion. Real write/check/restore only separate disposable Restic repo until approved single-writer handoff, no init/forget/prune/unlock/repair against production S3. H2 read-only proves reachability, not write. No second writer or dual heartbeat.

## H6 — approved cutover

Only H0–H5 PASS + separate owner approval. Agree UTC window, RPO actual age, RTO goal proposed 30 min to revert DNS (not SLA), reserve old host payment through H7, responsible owner/rollback consent. Old Nginx/TLS/releases/SSH intact, both current release identities identical, no deploys in flight. If source changed after H2 repeat only affected snapshot/staging/smoke. Check external new TCP80/443 and old HTTPS usable. Export exact Cloudflare record IDs/values/proxy/TTL (lower TTL only approved, wait old TTL). Preserve DNSSEC/NS/DS/DNSKEY, mail/MX/DKIM/SPF/DMARC/CAA, Workers, unrelated records. Switch only actual web A origin pointing to old address; keep CNAME if correct chain, change/remove stale AAAA only if necessary/approved; preserve proxy settings and TTL. No retired record.

1. Repoint DNS; check authoritative and 2 independent validating resolvers A/AAAA/AD + DS/DNSKEY for both domains, public TLS four names, headers/bilingual smoke; EU and if possible RU web tests (not GPT API). Cloudflare proxy check edge plus origin direct. Keep 8 HTTPS monitor URLs unchanged, verify UP and contacts; no duplicate or artificial outage.
2. With flags false, repoint both env host/user/key/known_hosts, VPS_ORIGIN_HOST unchanged. After public acceptance + separate permission enable flags one at a time; frontend manual main publish_production=true, Saypix next approved normal main push. Actual successful verify/deploy jobs, exact SHA/artifact/current, in-lock and external smoke. Without real hosted runs CI gate PENDING. No repeat CI during preparation.
3. Single writer handoff: pause/drain old offsite/check/health/heartbeat tasks under consent; keep old Nginx/SSH and valid certs. Agree old certbot pause based on DNS ownership, keep expiry/config for rollback. New certbot.timer enable after DNS, verify config/ACME/hook and normal scheduled lifecycle, no force-renew. After separate approval attach existing Restic writer credentials, enable backup/check timers and wait ordinary jobs or separately authorized invocation; full read-data; verify new snapshot from new host and exact four files SHA/size/GZIP via independent restore. Only genuine success + active timers → enable health timer and OnSuccess sender. No copied success statuses; no dual sender. Heartbeat VPS Recovery Health last check updates, timeout 30m+15m grace, health <=120s, freshness offsite 28h/check 8d. If grace too short agree maintenance/alert not fake heartbeat. Owner validates email/Telegram and nine monitors UP.
4. Any serious failure stop further writes and rollback; don't increase HSTS, deploy SomaVitals or clean components.

## H7 — rollback and completion

Trigger: invalid TLS/SNI/chain, access failure, release/hash mismatch, 5xx/monitor down, locale/redirect/HSTS/CSP divergence, CI failure, ambiguous backup writer. Preauthorize rollback as part of H6. If old lost/compromised do not revert DNS to it; known-good replacement/incident plan.

Rollback: disable both deployment flags, drain in-flight; stop new backup/check/health/heartbeat writer before old resume, retain logs/snapshots. Test old IP+TLS first; restore exact exported old Cloudflare A/AAAA/CNAME/proxy/TTL values, authoritative+2 resolver DNSSEC, public smoke 4 names; keep both origins through cache expiry; HSTS cached cannot immediately clear. Restore old GitHub host/user/key/known_hosts, enable flags only after old smoke and consent; if old key unavailable leave deploy off. Resume old single backup writer + heartbeat only actual successful status, Certbot if paused, verify 9/9. Isolate replacement, never cancel/delete resources automatically. Record UTC change/reason/actual RTO; keep public data variants aligned. Frontend release rollback separately using pinned production-remote.py rollback RELEASE_ID (verified manifest/smoke.py), Saypix transactional auto rollback; never manually switch current during CI. Nginx journal only pre-current pointer; separate reviewed config rollback for live origin.

DONE evidence gates: H0 actual source/dns/inventory + independent credentials; H1 console, pinned SSH, expected listeners/modules/owners; H2 fresh exact S3 set + SHA/size/GZIP/11 rows/sidecars; H3 TLS/Nginx, manifests and relative current links/hashes/permissions; H4 local full production smoke + external --resolve, retired reject, HTTP/ACME/gzip/headers; H5 separate keys, systemd/dependencies and retained inactive Caddy, no stale status; H6 DNSSEC/public smoke, BOTH actual CI deploys and executable rollback, 8 HTTPS + genuine single heartbeat, new full backup/check/independent restore, certbot timer/config/hook. Natural autonomous issuance remains future observation until due, not claimed; no forced issuance merely for completion. H7 observation at least 48h proposed (extend to include full integrity check; never close until actual full check and recovery passed), no regressions/OOM/disk pressure/alerts, owner accepts; no old host cancellation until separate consent. Retention timer only after dependency/prune review and separate authorization. Evidence ledger gate UTC start/end/operator/ref/host role/PASS FAIL BLOCKED/IDs privately/rollback/deviations/action; no secrets/actual private snapshot IDs/archive content in PR. RTO measured from decision to verified public service, actual RPO from recovery point age, single VPS not HA.

Current status: repository refs/jobs/artifact metadata confirmed, live inventory/fresh snapshot/new host unknown; H1–H7 NOT RUN/BLOCKED. New helper tests local synthetic only, no F2 repetition. No external mutations or CI.

## Команды (после соответствующих разрешений)

Запускать только на указанном host; переменные NEW_IP, CONFIRMED_NEW_HOSTNAME, PRIVATE_INVENTORY, SNAPSHOT, SET, SAYPIX_RELEASE_PY и FRONTEND_REMOTE_PY заполняются владельцем проверенными реальными значениями. Checkout exact H0 site refs and reviewed infra commit; absolute script paths, root-controlled trusted checkout. Не публиковать секреты или private reports.

### A — host/controller
```bash
# Replacement only:
hostname; cat /etc/os-release; uname -m
lsblk -f; df -h; free -h
ip -br addr; ip route; ip -6 route
timedatectl; sudo ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
sudo sshd -t; sudo sshd -T
sudo ss -lntup; sudo ufw status verbose; sudo nft list ruleset
# Controller (verified private inventory, only replacement):
python3 -m venv .venv
.venv/bin/python -m pip install -r iac/requirements.txt
.venv/bin/ansible-playbook --syntax-check iac/web-baseline.yml
.venv/bin/ansible-playbook -i "$PRIVATE_INVENTORY" --check iac/web-baseline.yml
# Only after owner approval:
.venv/bin/ansible-playbook -i "$PRIVATE_INVENTORY" iac/web-baseline.yml -e web_bootstrap_approved=true
# Replacement:
nginx -V; ls -l /etc/nginx/modules-enabled
dpkg-query -W nginx nginx-common libnginx-mod-http-js libnginx-mod-http-headers-more-filter libnginx-mod-stream certbot restic chrony rsyslog apparmor
getent passwd deploy zolotoyprod; id deploy; id zolotoyprod
```

### B — protected independent read-only retrieval and stage
```bash
set -euo pipefail
# Replacement root session only (Mac uses its existing independent recovery runbook).
test "$(id -u)" = 0
test "$(hostname)" = "$CONFIRMED_NEW_HOSTNAME"
umask 077
WORK="$(realpath "$(mktemp -d /var/tmp/hostkey-recovery.XXXXXXXX)")"
export WORK SNAPSHOT SET
# Only interactively in a trusted, non-recorded terminal, verified encrypted WORK:
python3 -B - <<'PY'
import os, sys, shutil, getpass, warnings
from pathlib import Path
sys.path.insert(0, "scripts")
from rehearse_independent_recovery import retrieve_four, validate_identity
snapshot, name = os.environ["SNAPSHOT"], os.environ["SET"]
validate_identity(snapshot, name)
work = Path(os.environ["WORK"])
env = {"PATH": "/usr/bin:/bin", "HOME": str(work), "AWS_DEFAULT_REGION": "ru-1"}
try:
    if not sys.stdin.isatty():
        # This heredoc supplies code; getpass uses /dev/tty.
        with open("/dev/tty"):
            pass
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        for key in ("RESTIC_REPOSITORY", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "RESTIC_PASSWORD"):
            env[key] = getpass.getpass(key + " (hidden): ")
    if not all(env.values()) or not env["RESTIC_REPOSITORY"].startswith("s3:https://"):
        raise SystemExit("Recovery credentials refused")
    restic = shutil.which("restic")
    if not restic:
        raise SystemExit("Restic missing")
    retrieve_four(restic, env, snapshot, name, work / "set")
finally:
    env.clear()
PY
python3 -B scripts/rehearse_independent_recovery.py \
  --from-recovery-set "$WORK/set" --stage-dir "$WORK/selected" \
  --acknowledge-sensitive-data
python3 -B scripts/review_certbot_systemd.py "$WORK/set" --production-only
python3 -B scripts/review_backup_wrappers.py "$WORK/set"
python3 -B scripts/stage_hostkey_extras.py "$WORK/set" \
  --stage-dir "$WORK/sidecars" --acknowledge-sensitive-data
# Owner creates $WORK/reviewed-paths.json as private 0600 exact JSON list.
# Review actual archived filenames, not guessed path indices.
python3 -B scripts/stage_hostkey_extras.py "$WORK/set" \
  --stage-dir "$WORK/extras" --paths-file "$WORK/reviewed-paths.json" \
  --acknowledge-sensitive-data
```

### C — replacement Nginx (after separately reviewed TLS installation, before current)
```bash
python3 -B scripts/restore_nginx.py --stage "$WORK/selected/reviewed-config" \
  --plan "$WORK/selected/nginx-plan.json"
sudo python3 -B scripts/restore_nginx.py --stage "$WORK/selected/reviewed-config" \
  --plan "$WORK/selected/nginx-plan.json" --apply --confirm-host "$CONFIRMED_NEW_HOSTNAME"
sudo nginx -t
# Rollback ONLY before release pointers exist if necessary:
# sudo python3 -B scripts/restore_nginx.py --rollback-journal "$REVIEWED_JOURNAL" --confirm-host "$CONFIRMED_NEW_HOSTNAME"
```

### D — replacement release installation
```bash
# Root, new host only, trusted absolute script paths, WORK private:
set -euo pipefail
test "$(id -u)" = 0
test "$(hostname)" = "$CONFIRMED_NEW_HOSTNAME"
# Verify supplemental stage still matches its private report before any copy.
python3 -B - "$WORK/sidecars" <<'PY2'
import hashlib, json, os, stat, sys
from pathlib import Path
root = Path(sys.argv[1])
report = json.loads((root / "review.json").read_text())
for row in report.get("files", []):
    path = root / "files" / row["path"]
    info = path.lstat()
    assert path.resolve() == path and stat.S_ISREG(info.st_mode)
    assert info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o600
    assert info.st_size == row.get("bytes")
    assert hashlib.sha256(path.read_bytes()).hexdigest() == row.get("sha256")
assert report.get("safe_to_install") is False
PY2
SAY_ID="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["release_ids"]["saypix"])' "$WORK/selected/review.json")"
ZOL_ID="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["release_ids"]["zolotoy"])' "$WORK/selected/review.json")"
[[ "$SAY_ID" =~ ^[0-9a-f]{40}$ && "$ZOL_ID" =~ ^[0-9a-f]{40}-[1-9][0-9]{0,19}-[1-9][0-9]{0,5}$ ]]
SAY=/var/www/maxzolotoy
ZOL=/var/www/zolotoy-dev-production
SR="$SAY/releases/$SAY_ID"
ZR="$ZOL/releases/$ZOL_ID"
for path in "$SAY/current" "$ZOL/current" "$SAY/rollback-pending" "$SR" "$ZR" /var/www/zolotoy-dev/releases/current; do
  test ! -e "$path" && test ! -L "$path" || exit 1
done
# Verify parent directories are not links; compare ownership to Ansible baseline:
for path in "$SAY" "$SAY/releases" "$ZOL" "$ZOL/releases"; do
  test -d "$path" && test "$(realpath "$path")" = "$path" || exit 1
done
mkdir -m 0755 "$SR" "$ZR"
mkdir -m 0755 "$ZR/site"
cp -R "$WORK/selected/web-payload/saypix/." "$SR/"
cp -R "$WORK/selected/web-payload/zolotoy/." "$ZR/site/"
for side in manifest.json smoke.py; do
  install -m 0644 "$WORK/sidecars/files/var/www/zolotoy-dev-production/releases/$ZOL_ID/$side" "$ZR/$side"
done
test -z "$(find "$SR" "$ZR" ! -type d ! -type f -print -quit)"
chown -R deploy:deploy "$SR"
chown -R zolotoyprod:zolotoyprod "$ZR"
find "$SR" "$ZR" -type d -exec chmod 0755 {} +
find "$SR" "$ZR" -type f -exec chmod 0644 {} +
diff -r "$WORK/selected/web-payload/saypix" "$SR"
diff -r "$WORK/selected/web-payload/zolotoy" "$ZR/site"
for side in manifest.json smoke.py; do
  cmp "$WORK/sidecars/files/var/www/zolotoy-dev-production/releases/$ZOL_ID/$side" "$ZR/$side"
done
python3 -B - "$FRONTEND_REMOTE_PY" "$ZR" "$ZOL_ID" <<'PY'
import runpy, sys
from pathlib import Path
m = runpy.run_path(sys.argv[1])
verify_release = m["verify_release"]
verify_release(Path(sys.argv[2]), sys.argv[3], mandatory_machine=True)
PY
python3 -B - "$SAYPIX_RELEASE_PY" "$SR" <<'PY'
import pwd, runpy, sys
from pathlib import Path
m = runpy.run_path(sys.argv[1])
validate_layout, tree_files = m["validate_layout"], m["tree_files"]
validate_layout(tree_files(Path(sys.argv[2]), pwd.getpwnam("deploy").pw_uid))
PY
# No concurrent CI or prune; locks must not exist yet:
for lock in "$SAY/releases/.deploy-maxzolotoy.lock" "$ZOL/releases/.deploy-production.lock"; do
  test ! -e "$lock" && test ! -L "$lock" || exit 1
done
runuser -u deploy -- sh -c 'umask 077; set -C; : > /var/www/maxzolotoy/releases/.deploy-maxzolotoy.lock'
runuser -u zolotoyprod -- sh -c 'umask 077; set -C; : > /var/www/zolotoy-dev-production/releases/.deploy-production.lock'
runuser -u deploy -- ln -s "releases/$SAY_ID" "$SAY/current"
runuser -u zolotoyprod -- ln -s "releases/$ZOL_ID/site" "$ZOL/current"
test "$(readlink -f "$SAY/current")" = "$SR"
test "$(readlink -f "$ZOL/current")" = "$ZR/site"
stat -c '%U:%G %a %n' "$SR" "$ZR" "$ZR/site" "$SAY/releases/.deploy-maxzolotoy.lock" "$ZOL/releases/.deploy-production.lock"
sudo nginx -t
# Only after new-host activation permission:
sudo systemctl enable --now nginx
```

### E — local production functions and explicit direct-IP checks
```bash
# Replacement, exact reviewed scripts, root-controlled source checkouts:
python3 -B - "$SAYPIX_RELEASE_PY" "$SR" <<'PY'
import pwd, runpy, sys
from pathlib import Path
m = runpy.run_path(sys.argv[1]); p = Path(sys.argv[2])
smoke, tree_files = m["smoke"], m["tree_files"]
smoke(p, tree_files(p, pwd.getpwnam("deploy").pw_uid))
PY
python3 -B - "$FRONTEND_REMOTE_PY" "$ZR" "$ZOL_ID" <<'PY'
import runpy, sys
from pathlib import Path
m = runpy.run_path(sys.argv[1]); p = Path(sys.argv[2])
verify_release, smoke = m["verify_release"], m["smoke"]
verify_release(p, sys.argv[3], mandatory_machine=True)
smoke(p / "site")
PY
# Owner machine; NEW_IP is confirmed replacement IPv4. No DNS changes:
for host in maxzolotoy.com www.maxzolotoy.com origin.maxzolotoy.com zolotoy.dev; do
  curl --disable --noproxy '*' --proto '=https' --connect-timeout 5 --max-time 15 \
    --resolve "$host:443:$NEW_IP" -sS -D - -o /dev/null "https://$host/"
  openssl s_client -connect "$NEW_IP:443" -servername "$host" \
    -verify_hostname "$host" -verify_return_error </dev/null >/dev/null
done
test "$(curl --disable --noproxy '*' --resolve "www.maxzolotoy.com:443:$NEW_IP" \
  -sS -o /dev/null -w '%{http_code} %{redirect_url}' 'https://www.maxzolotoy.com/en/?b2=1')" = '308 https://maxzolotoy.com/en/?b2=1'
curl --disable --noproxy '*' --resolve "zolotoy.dev:443:$NEW_IP" -fsS https://zolotoy.dev/_release
test "$(curl --disable --noproxy '*' --resolve "origin.zolotoy.dev:80:$NEW_IP" \
  -sS -o /dev/null -w '%{http_code}' http://origin.zolotoy.dev/)" = 410
# Expect TLS failure for both names (not merely certificate-name mismatch):
for host in origin.zolotoy.dev unknown.invalid; do
  if openssl s_client -connect "$NEW_IP:443" -servername "$host" </dev/null >/dev/null 2>&1; then
    echo "Unexpected handshake: $host"; exit 1
  fi
done
```
