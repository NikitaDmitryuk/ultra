# Research: Простая очистка и переустановка

Исследование локальных исходников и документации, включая незавершённые изменения рабочего дерева; ни один факт о текущем удалённом хосте не подтверждён. Решения ниже — проект, не разрешённый сегодня runbook.

## R1. Уменьшить область задачи, а не выключить gate

**Decision:** один операторский последовательный сценарий без нового распределённого controller, rollback, lease или протокола обработки legacy receipts. Отдельно prepare/inspect и apply с явными этапами и точками остановки; обычные команды остаются закрытыми там, где их предусловия не выполнены. Новый путь должен целиком заменить небезопасную ветку, а не вызвать её через скрытый флаг.

**Rationale:** `docs/production-replacement.md` §§ статуса и границы БД, `cmd/ultra-install/production_replace_remote.go:387` прямо блокируют мутации. `executeProductionReplacement` в `production_replace.go` привязан к `AdmitFailedExecution`, старому SSH census, retirement и bootstrap. `internal/deployansible/execution_abandon.go`, `execution_fence.go`, `replacement_reservation.go` требуют совместимые артефакты. Локальное отсутствие receipt не устанавливает исход удалённой операции. Цель — новый ограниченный namespace только после остановки всех старых писателей и согласования внешних эффектов, не объявлять старый receipt успешным.

**Alternatives:** добавить форматы legacy receipt (возвращает тупик); отключить gate/lease (не защищает); отдельные VPS/OS reinstall (запрещено); новый распределённый fencing coordinator (не соответствует простоте). Полное удаление legacy и обновления без потерь остаются в 009.

## R2. Доверие и остановка всех писателей

**Decision:** предусловие — владелец подтверждает эксклюзивное обслуживание всего парка и источников команд, включая CI, прежних операторов, другие контроллеры и внешние сервисы. Оператор прекращает или изолирует независимые источники доступа на окно; если нельзя подтвердить это организационно или технически, не применять. Один локальный lock предотвращает повтор своего сценария, не защищает от другого root. Никаких изменений глобальной SSH policy для доказательства отсутствия будущих root-процессов. Реально проверять jobs, активацию, effective unit и descendants; неизвестное устраняет человек, не автоматический kill по argv.

**Rationale:** `production_replace_remote.go` фиксированный список пропускает, например, monitor, warp watchdog и prune; они встречаются в `deploy/ansible/roles/{monitor,warp,recovery}`. `roles/recovery_primary` содержит backup/reconcile timers на primary. `workers()` проверяет argv и не может доказать отсутствие detached execution. Даже perfect census не заменяет эксклюзивность. На primary допускается согласованная остановка доказанных Ultra automation writers, но не PostgreSQL/SSH; retained tunnel/replica остаются живыми.

**Alternatives:** SSH liveness policy, периодический census или пустая блокировка вместо эксклюзивности — не гарантия; все процессы root убивать нельзя. Persistent stop barriers для проверенных activation sources остаются нужны до передачи новым unit, включая после reboot.

## R3. Граница файлов

**Decision:** минимальный role-specific список точных disposable объектов и отдельно сохраняемых, с origin checks. Для неизвестного дерева не делать рекурсивное удаление; выбирать атомарную изоляцию проверенного объекта на том же filesystem или явное удаление отдельных проверенных leaf. Не очищать общие package/system trees. Изолированные legacy данные не являются rollback, не исполняются новым контуром; отдельная последующая чистка только после приёмки.

**Rationale:** старая функция `remove` в `production_replace_remote.go:702` включает `/var/lib/ultra-ansible`, `/opt/ultra-ansible`, `/opt/ultra-recovery`, `/var/lib/ultra-relay/vultr` и отдельные config files; это не доказательство безопасного владения. `bootstrap_preserve_primary.go` требует прежние routes, credentials и identity; `bootstrap-bridge.yml` проверяет pins/UUID. В `docs/architecture.md` ключ подписки хранится отдельно от БД. Старые каталоги могут содержать нужные fleet identity и cloud-operation pins; сначала сохранить нужные данные в закрытом namespace, не переносить исполняемый legacy state. Проверки не раскрывают содержимое секретов оператору/логу.

**Alternatives:** blanket rm, переименование всего `/etc/ultra-relay`, очистка по UID/префиксу — недопустимы; оставлять все old runtime — не выполняет цель. При непроверяемом layout остановка, не расширение allowlist автоматически.

## R4. Primary и отсутствие миграции

**Decision:** проверять system identifier, primary/replica role, DB name, schema catalog/version set (не только max), ожидаемые критические объекты/permissions и routes read-only; candidate должен поддерживать существующую схему. В новом install path и при каждом старте/reconnect его приложений — режим подключения existing schema без migration, с fail closed при несовпадении. Fresh install/migrate остаются отдельными. Primary SSH только чтение/наблюдение кроме отдельно разрешённой остановки Ultra automation; восстановление monitor objects, replication slot, authorization и DNS — отдельно согласуемые операции, не автоматически на primary в этом пути. Если существующие tunnel/standby/monitor prerequisites отсутствуют, остановка и отдельно разрешённая починка.

**Rationale:** `internal/db/db.go` Open вызывает migrate, OpenLazy только открывает pool; runtime.go, monitor_access.go, static_budgets.go используют Open. `internal/db/migrate.go` выполняет DDL; catalog в `internal/db/migrations`. `bootstrap.yml` даже в preserve mode вызывает postgres monitor и db_tunnel authorize. Значит недостаточно выставить preserve flag или проверить max. Требуется явный аудит startup hooks и вызовов ролей; SQLC остаётся источником схемы. В тестах проверять отсутствие DDL, в том числе при перезапуске после изменения версии, и данных до начала ожидаемого прикладного трафика.

**Alternatives:** migration при первом запуске «ничего не сделает» — непроверяемая гарантия; revoke всех DB прав у приложения ломает штатные записи. Use read-only transaction/role для inspection; обычный доступ в runtime без миграционного пути.

## R5. Managed exit и provider

**Decision:** сохранить реальный узел, immutable route identity и необходимый operation linkage; снять read-only снимок до остановки и повторно после прекращения всех writers. Обязательное согласование незавершённых provider, DNS, firewall, deploy/gaming/retirement операций до очистки нужной им evidence и до нового worker. Если терминальный исход не установлен авторитетным наблюдением или оператор не разрешил отдельное согласование — halt, не повторять действие. Новый bridge VPN работает с выключенным mutating fleet worker/admission до согласования; перед включением вновь подтвердить факты и сохранённые links. Managed exit не включать в destructive inventory; обновлять только необходимый runtime для совместимости/ping при доказанной identity и отдельной проверке.

**Rationale:** `internal/cloud/service.go` Step автоматически продвигает pending/unknown операции; создание relay cloud service в `cmd/ultra-relay/cloud.go`. `internal/db/sqlc/models.go` CloudOperation имеет State и Body, ExitNode содержит UUID и pin. `docs/production-replacement.md` §§ 357+ описывает потерю bridge-local pins при cleanup и необходимость отдельного managed exit обновления. Provider request может пережить worker и SSH. Утрата old receipt не разрешает новый create/delete. Нужен обзор повторно стартующих background controllers, включая user-facing API.

**Alternatives:** считать отсутствие cloud node в `p.Exits` доказательством отсутствия операций; запускать старый recovery или сбросить pending; оставить provider permanently disabled — функциональность ниже требований. Никакие облачные мутации не нужны для нормального clean reinstall.

## R6. Bootstrap и повторы

**Decision:** повторно использовать render/install roles и проверенные компоненты, но отдельный малый orchestration path со свежим execution namespace; статические stages должны безопасно сходиться при повторе по фактическим unit/binary/spec/identity. Не запускать весь legacy bootstrap через обход admission. Audit `ansible_bootstrap*`, `bootstrap*.yml`, role relay/controller/ingress и `deploy/ansible/controller.py` на side effects; выделить применимый subset как поддерживаемый install path. Новый namespace готовится после согласованного fence; old namespace архивируется только после подтверждения прекращения доступа из всех dispatchers, включая local `internal/deployansible/local.go`. Новый installer не получает доступ к старому как fallback. Если неизвестное состояние невозможно отнести к старому/новому, handoff оператору. Не внедрять новый receipt compatibility layer.

**Rationale:** существующие роли запускают службы, изменяют DNS, primary и сертификаты; `bootstrap_preserve_primary.go` требует сохранённый source route. `production_replace.go` Checkpoint фиксирует stage, не факт результата. Сохранённый scope и digest нужны для восстановления после обрыва, но не авторизуют повтор destructive/remote side effects. Сохранять конкретные units masked до установки проверенного нового содержимого и явной активации; marker сам по себе не открывает маску. Кандидат и все его inputs immutable/private; различать подготовленное, старое остановленное, частичное и новое работающее состояние; не повторять очистку при новом runtime.

**Alternatives:** запуск прямого Ansible в обход guards, повтор legacy receipts или новый автоматический rollback — нет. Для неоднозначного шага достаточно ручного решения с повторной диагности­кой; не требуется автоматическое восстановление из каждой произвольной поломки.

## R7. Транспорт, проверка, публикация

**Decision:** сохранить committed candidate build и проверку manifest, pin host keys и физический binding для всех операторских SSH включая Ansible; проверять route перед подключением и при возобновлении. TOFU лишь отдельное явное, записанное решение для отсутствующего ключа, не при конфликте. Сначала VPN с выключенной публикацией; endpoint Xray probe отдельно для каждого статического и cloud route с проверкой отсутствия fallback плюс public listener, клиентский трафик; затем ping per exit и реальный Happ subscription. Если publish не подтверждён, не считать завершённым; вернуть в непубликующий режим только после подтверждения состояния и остановки собственных writers либо вручную согласовать. VPN не удалять повторно.

**Rationale:** `docs/production-replacement.md` описывает `ssh-direct-socket.py`, `ULTRA_MANUAL_UPDATE_SSH_INTERFACE`/`SOURCE`, `last-deployed.config`, и отличие VPN probe от Happ acceptance. `scripts/manual-deploy.py` и `cmd/ultra-install/manual_update_verify.go` — кандидаты на переиспользование. `production_replace_exit_ping*.go` и untracked `live_exit_ping*.go` требуют отдельного ревью перед заимствованием, не считать готовыми.

**Alternatives:** ping по TCP/health без проверки выбранного маршрута, получение SSH ключа через Happ, auto TOFU — недостаточно. Без подтверждения реального публичного/GUI сценария статус partial, не full success.

## R8. Рабочее дерево и тестирование

**Decision:** сохранить все текущие изменения; перед реализацией получить от владельца решение о baseline и интеграции пересекающихся участков. Использовать новые файлы для изолированных частей и точечные изменения общих файлов после согласования. Не переносить весь незакоммиченный worktree в release build. Проверки локально с синтетикой, затем отдельный стенд systemd/cgroup v2, реальный SSH и PostgreSQL, fake provider с отложенными эффектами, отдельный тестовый клиент. Доступность изолированного стенда и GUI не подтверждена; это acceptance gates, не повод подключаться к рабочим узлам.

**Rationale:** `git status` показывает незавершённые replacement fence/journal model, snapshot, live exit ping, `internal/deployansible/{lifecycle,local,rebuild_fence,service}*`, восстановление DNS и docs; `make release-dist` собирает committed HEAD (docs/development.md). Нельзя автоматически заменять или считать уже реализованными эти наработки. `make test` без DATABASE_URL не проверяет DB. Никаких новых зависимостей и изменений горячего пути.

**Alternatives:** git reset, stash, commit чужих изменений, тест на production — запрещены. Полный системный тест в моках не заменяет реальный systemd.
