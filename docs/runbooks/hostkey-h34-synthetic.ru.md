# HOSTKEY H3/H4 — офлайн-репетиция синтетической транзакции

[English](hostkey-h34-synthetic.md) · **Русский**

Delta к [#48](https://github.com/Officialsayp/personal-infra/pull/48) от
`53d2888602b52d3335e15ad93840ce876b16b936`. По отчёту владельца H1 завершён
на HOSTKEY UK 2/4/60 Ubuntu 26.04.1 x86_64; H2 на VPS подтвердил создание
file-backed LUKS2/ext4 6 ГБ, закрытие/повторное открытие, отказ при piped
crash handler и cleanup. Реальное независимое S3 retrieval **не принято**.
H0/H1/F2 и существующий [H0–H7 runbook](hostkey-frankfurt-migration.ru.md)
остаются без переписывания.

## Граница

[rehearse_h34.py](../../scripts/rehearse_h34.py) создаёт собственную закрытую
непривилегированную temp-root лабораторию 0700 под каноническим /var/tmp
(может разрешиться в /tmp). Root, произвольные live пути и production input
отклоняются. Используются только синтетический архив и новые EC fake
root/intermediate CA и leaf certs; CA не устанавливается в trust store.
Переиспользуются `recovery_archive`, `recover_web_releases`,
`stage_hostkey_extras`, `restore_nginx.load_plan/assert_new_host/apply_reviewed`.
Последний применяется к отдельному disposable candidate со
**структурным валидатором**, не nginx -t; реальный CLI и production guard
не меняются. Никаких реальных Nginx syntax/listener, renewal, сети, S3,
DNS, service start или firewall. Для production нужна отдельная
привилегированная реализация и допуск.

Модель путей/ролей IaC представлена разными synthetic archive uid/gid
(root=0, deploy=15001, zolotoyprod=15002). Реальные лабораторные файлы
принадлежат непривилегированному пользователю, не настоящим deploy accounts.
Проверяются режимы и роли, но OS-изоляция аккаунтов **не доказана**.
Архивный код, включая smoke.py, не исполняется. Запускаются только
локальные layout/hash функции точных pinned verifiers, не HTTP smoke.

## Локальный запуск (без CI и сети в лаборатории)

Поместить *уже полученные* точные файлы в приватный локальный каталог PINS
под указанными именами. При необходимости получить и проверить код вне lab:

- `saypix-release.py`: [scripts/release.py](https://github.com/Officialsayp/maxzolotoy-com/blob/50dd546026be072cd76e5234576df3a290007d57/scripts/release.py),
  SHA-256 `2c85b1c3100cddb6a5a5fbd0aad4655f6b9890fe138c2a1e76b292becc9b0b01`.
- `production-remote.py`: [scripts/selectel/production-remote.py](https://github.com/Officialsayp/zolotoy-dev-frontend/blob/91b99a769221ac3f57fdd15f3a58e47d3f849293/scripts/selectel/production-remote.py),
  SHA-256 `be051404920c33441cc19c2c6d26bcf92998c3950d250cc3f69fa0697d914f1c`.
- `smoke.py`: [scripts/selectel/smoke.py](https://github.com/Officialsayp/zolotoy-dev-frontend/blob/91b99a769221ac3f57fdd15f3a58e47d3f849293/scripts/selectel/smoke.py),
  SHA-256 `edd10b8b1eef91c561d34c46cb841da21e288f122db4b9591baba5ed82627b03`.

Нужны Linux non-root, Python 3, OpenSSL и Linux renameat2 с RENAME_NOREPLACE.
Не редактировать manifest. Сохранить выданные абсолютный LAB и manifest SHA
в независимом приватном ledger.
Fixture явно помечен synthetic и использует точные IDs:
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

Manifest фиксирует host/machine identity, dev+inode lab/root/stage,
source archive/tree/sidecars, parent identities, фиксированный план
ролей/путей, исходные и новые hashes/modes/inodes, H4 contract. TLS fullchain —
точные leaf+intermediate; cert/key public keys и exact DNS SAN совпадают,
OpenSSL проверяет только fake CA. Четыре lineage, в каждой воссоздаются
relative cert, chain, fullchain, privkey links; escape/cross-lineage запрещены.

22 атомарных no-overwrite moves: TLS, reviewed Nginx prior/new files, оба
release trees и независимые locks, затем два relative current. Оба pinned
verifiers должны пройти перед первым current и повторно перед вторым.
Частичный release/current не считается live-ready. Intent/result отдельно
сохраняются через fsync + atomic journal replacement; данные и родительские
каталоги fsync, при resume сверяются оба конца операции. Explicit rollback
обращает проверенный префикс moves; pending forward intent без move
отменяется. Завершённый rollback терминальный: нельзя начать новую forward
транзакцию тем же журналом. Stale/ambiguous journal, подмена
bytes/modes/inodes, unexpected siblings, symlink/hardlink, parent drift
или удерживаемый lock — отказ. Никакого overwrite или best-effort удаления
чужого. Закрытая lab и single writer обязательны: нет защиты от
злоумышленника с тем же UID или root, переписавшего всю доверенную lab/ledger,
нет доказательства гарантий железа при потере питания. Orphan journal tmp
не используются. Прерванный prepare не имеет применимого manifest и
не пишет live; после идентификации удалить только эту synthetic lab.
При отказе не переопределять expected SHA или исправлять журнал вручную.

## H4 evidence

[Генератор контракта и строгий валидатор](../../scripts/h34_evidence.py)
создаёт immutable `LAB/source/h4-contract.json` при prepare.
Фиксируются fake IP из documentation range, direct IP/peer и port,
scheme/Host/SNI/path/method, no proxy/redirect following, verified TLS
fingerprint/SAN/chain или точный handshake reject, status, точные headers
(fixture HSTS/CSP, noindex, canonical, MIME, caching), redirects с query,
RU/EN и hashes фактических fixture bytes, release ID, ACME challenge,
retired HTTP 410 и retired/unknown TLS reject. Старый origin и edge peer
отдельны и отвергаются. Для gzip hash декодированных bytes.
HTTP-запросов нет: тесты создают явно synthetic observations и отвергают
неполные/неверные evidence; результат никогда не live PASS.
`validate-evidence --lab "$LAB" --manifest-sha "$SHA" --evidence
"$LAB/evidence.json"` только после полного forward H3 проверяет фиксированный
приватный файл. Не выдавать fixture observations за реальные измерения.

Для будущего H4 отдельно pin new/old/edge addresses, реальные сертификаты,
H0 headers и artifact hashes; собрать фактические direct endpoint запросы
с SNI/Host, no proxy/no DNS cutover по существующему production runbook и
с отдельным согласием. Сохранить DNSSEC, HSTS и rollback. Реальные H2,
ownership/permissions, Nginx modules/config test, TLS lifecycle,
live H3/H4 и H5–H7 ещё pending. Без SomaVitals и медицинских данных.
