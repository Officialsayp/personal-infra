# Двухплощадочный деплой статических сайтов — подготовленный пакет (02.01.2027)

[English](README.md) · **Русский**

Статус: код и локальные проверки; **на production VPS не устанавливалось**. Основание — фактически внедрённый GeoEdge в PR #50, а не синтетическая репетиция восстановления #49. Текущие релизы обоих сайтов совпадают на двух VPS. Старые односерверные repository variables оператор проверил и перевёл в false: DIRECT_ORIGIN_DEPLOY_ENABLED и SELECTEL_PRODUCTION_DEPLOY_ENABLED. Оставить false. Новый DUAL_ORIGIN_DEPLOY_ENABLED (repository variable) также оставить отсутствующим/false до всех критериев допуска.

## Интеграция

- Officialsayp/maxzolotoy-com, SHA 50dd546026be072cd76e5234576df3a290007d57: max-workflow.yml.template заменяет .github/workflows/deploy-direct-origin.yml.
- Officialsayp/zolotoy-dev-frontend, SHA 91b99a769221ac3f57fdd15f3a58e47d3f849293: front-verify.yml.template заменяет .github/workflows/verify.yml; front-deploy.yml.template заменяет .github/workflows/deploy-selectel-production.yml.
- В каждом репозитории разместить точную проверенную копию dual_origin.py как scripts/dual_origin.py. Сохраняются существующие сборка, тесты, передача immutable artifact, pin action SHA, очередь production и запрет устаревшего main. Не загружать код из неприкреплённой версии другого репозитория.

Для каждого репозитория отдельный environment dual-origin-production, только main, reviewer при наличии; frontend reusable workflow получает environment secrets на уровне своей job. Четыре независимых SSH-ключа по паре сайт/сервер. В каждом environment: RU_SSH_KEY, RU_KNOWN_HOSTS, UK_SSH_KEY, UK_KNOWN_HOSTS. Known-hosts — одна точная ED25519-запись по независимо сверенной доверенной стороне. Не использовать один ssh-keyscan как проверку подлинности. Секреты не помещать в Git, чат, артефакты или логи. Не включать нового деплоя до подтверждённого лимита CI.

## Допуск на реальные серверы (не выполнен)

1. Проверить совпадение текущих release ID и точных хешей на обоих VPS, loopback HTTPS и прямые RU aliases, запас диска. Разрешить любое legacy rollback-pending. Подтвердить реальную совместимость retention/prune со старым flock и symlink dual-origin-previous, dual-origin-candidate; никакого удаления/изменения таймеров вслепую.
2. Установить root-owned/non-writable /usr/local/lib/dual-origin/dual_origin.py и два отдельно проверенных pinned upstream файла max-release.py и front-release.py (pins.json). Runtime проверяет их SHA-256. Учетные записи deploy и zolotoyprod не имеют sudo, не могут изменять код, SSH authorization, Nginx и чужие релизы.
3. Создать четыре раздельных ограниченных ключа в root-owned AuthorizedKeysFile, в реальном SSH Match policy запретить произвольную команду, SCP/SFTP/TTY/forwarding/user rc. Пример для deploy на RU:

       restrict,command="/usr/bin/python3 -B /usr/local/lib/dual-origin/dual_origin.py remote max ru" ssh-ed25519 <OWNER_GENERATED_PUBLIC_KEY>

   Для zolotoyprod — front, HOSTKEY — uk. Проверить sshd -t и effective Match, не закрывать работающий админский доступ. Доказать, что новые ключи работают только с протоколом; затем в рамках утверждённого переключения отозвать только старые deploy keys, не трогать личные/Gateway/admin ключи.
4. render_asset_pool.py преобразует только офлайн копии профилей и пишет stdout. max-conf применить к основному apex/origin include и отдельному RU fallback wrapper; front-conf/front-js — к основному frontend и отдельно RU fallback. До применений сравнить diff, проверить реальный nginx -t и изолированные канарейки GET/HEAD/Range, нормализацию путей, unknown/404/405/416, MIME/CSP/noindex/canonical, компрессию, ACME и точные bytes. Не менять Worker/DNS. Пул под существующим release root — только проверенные публичные assets, добавление без перезаписи, атомарный rename/fsync, коллизии URL блокируются. 256 MiB/4096 entries, резерв 100 MiB. Удаление не производится.
5. Изолированная репетиция отказов и rollback до реального применения. Первым разрешённым прогоном использовать текущий идентичный release (не менять публичный контент), проверить auth, обе стадии, exact digest, direct TLS, public HTTPS. Этот no-op не доказывает changed-assets сценарий: отдельно проверить старые и новые content-hashed URL на обеих площадках до переключения. При любой ошибке gate false.
6. Только после всех проверок и бюджета CI включить DUAL_ORIGIN_DEPLOY_ENABLED в одном repo за раз. Продолжить мониторинг двух origin, геомаршрутизации и прямого RU fallback. Не отключать старый VPS, не трогать SomaVitals/TeamSpeak/backend или данные.

## Как работает транзакция

Проверка одинакового release ID и содержимого обоих origins → stage одного и того же проверенного архива на обеих площадках → durable intent/защитные symlink → реальный HTTPS-проверяемый union старых/новых assets → сравнение staged digest → повторная проверка main → переключение RU, затем UK → pinned локальный smoke обеих площадок и обычный DNS/TLS public smoke → commit обоих → независимый reread.

**Это не атомарная распределённая транзакция:** на коротком промежутке HTML может отличаться. Пул делает старые и новые immutable assets доступными до переключения, снижая риск битых страниц при смене маршрута; одинаковый URL с различными байтами блокирует выпуск. Совместимость изменяемых маршрутов, MSW и других не-immutable файлов проверяется отдельно. При ошибке проводится попытка восстановить exact предыдущий release на обеих площадках. Потеря SSH ACK, kill runner или сетевой раздел могут оставить неизвестный исход/расхождение: следующий деплой остановится, нужен контроль и явное восстановление. Не утверждаем защиту от компрометации хоста/CI/deploy account, rollback всего диска, недоступного origin или абсолютный zero downtime.

Восстановление только по конкретному 64-hex transaction digest после чтения состояния обоих origins:

    python3 -B scripts/dual_origin.py recover max <TX_DIGEST> --confirm-rollback YES

Для frontend — front. Не использовать root, не удалять journal, не перезаписывать current вручную, если исход не доказан. При недоступном origin оставить gate false и сохранить историю. Сбой публичной проверки после commit — отдельно расследовать и явно решить, откатывать ли соответствующий transaction; не запускать прежний pipeline.

## Что реально проверено

- 13/13 синтетических protocol-тестов Python 3.12: stage-first, divergence, изменённые bytes, stale main, smoke/public edge failure, потеря ACK activation/commit, crash после pointer switch и явное восстановление.
- 5/5 локальных filesystem-тестов на временных вымышленных релизах с точными pinned verifier source blobs: реальный tar/materialize/verify/switch, pool collision/symlink и durable journal; без сети/Nginx/production.
- 6 преобразований exact input Nginx-профилей (max main/RU, frontend main conf/js и RU conf/js), два JS output разобраны Node 24.24.0. Реальный Nginx/actionlint в локальной среде отсутствует — обязательная runtime приёмка остаётся.
- Три шаблона YAML разобраны PyYAML 6.0.3; новые deploy/public bash snippets прошли bash -n. GitHub Actions не запускались.

Повторить локальные тесты:

    python3 -B test_dual_origin.py
    DUAL_MAX_VERIFIER=/secure/review/max-release.py DUAL_FRONT_VERIFIER=/secure/review/front-release.py python3 -B test_local_files.py

Точные исходники verifier получить заранее по pins.json, хранить вне Git. Этот пакет не изменяет реальные site repo, production, DNS и секреты. Изменения на серверах не заявлены.
