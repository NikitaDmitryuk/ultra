# Tasks: Relay Performance Hardening

Задачи редакции от 2026-12-17. Старые галочки OpenCode означали наличие чернового diff. Ни одна перенесённая задача не закрывается до указанной проверки. [P] означает независимую задачу внутри фазы. Номера относятся к этой редакции.

## Phase 1 — Setup

- [x] T001 [P] Разобрать текущий diff по историям и отметить кандидатов на повторное использование в `specs/001-relay-perf-hardening/research.md`. Сохранить исходные изменения до завершения сверки.
- [x] T002 [P] Дополнить `cmd/ultra-bench/` измерением throughput для туннеля и корректной передачей маршрута клиента. Сверить с C1 и покрыть JSON summaries тестом. CPU/RSS и прямой iperf3 фиксируются отдельными средствами по quickstart.
- [x] T037 Сделать локальный C1/SSH egress fail-closed: проверить маршрут по реальному `ip route get HOST from SOURCE`, связывать SSH source address и TCP/DNS сокеты тестовых инструментов с физическим интерфейсом; закрепить формат iproute2, несовпадение route/device/source и отсутствие fallback тестами. Resolver C1 и клиента задаётся явно без выбора DNS-провайдера; production не затрагивается.
- [ ] T003 Зафиксировать базлайн на рабочей версии по `specs/001-relay-perf-hardening/quickstart.md` после T002 и T037. SSH должен быть доказанно привязан к физическому интерфейсу через `scripts/ssh-direct-socket.py` (OpenSSH `-B` сам по себе TUN не обходит). Использовать явный resolver физического интерфейса; сохранять закрытый отчёт вне Git. Не закрывать задачу без идентификации установленного Ultra/Xray build, C1/C5 с разбросом, длительной передачи и reconnect, а также сопоставимого candidate-прогона.

## Phase 2 — Foundational

- [x] T004 Исправить блокирующую регрессию refresh в `cmd/ultra-relay/runtime.go` по [RuntimeLease](data-model.md#runtimelease) (FR-006). Wake и периодическая сверка должны доходить до источника. Пропускать можно повторное применение, если подтверждённое состояние то же.
- [x] T005 Проверить wake, внешнее изменение, неизменную конфигурацию при продлении lease, просрочку и восстановление после ошибки в `cmd/ultra-relay/runtime_test.go` (FR-006). Завершить до испытаний других историй.

## Phase 3 — US1. Доступ из российских сетей

- [x] T006 [US1] Закрепить параметры штатно выдаваемого XHTTP-профиля в `internal/config/` и подтвердить ValidateJSON для версии ядра проекта (FR-001). `TestPrimaryIngressXmuxPinned` фиксирует `stream-up`, Firefox fingerprint, XMUX `maxConnections=2` и `sessionIDTable=Base62`/`sessionIDLength=16-32`, валидирует полный профиль через `proxy.Runner.ValidateJSON`; `TestPublishedProfilesLocalTransfer` проверяет клиентскую передачу.
- [ ] T007 [US1] Выполнить матрицу клиентских прогонов и публичную пробу C2 по `specs/001-relay-perf-hardening/quickstart.md`: `/`, правильный XHTTP path с ошибочной авторизацией, неизвестный path, неподдерживаемый метод, 20+ коротких запросов, долгую сессию, конкурентные клиенты и повторное подключение (FR-001–FR-002, SC-001). Локальный `TestActualNginxPrimaryXHTTPServerFirstInteractiveSmallPayload` подтверждает HTML для GET/HEAD `/`, HEAD/PUT/OPTIONS на XHTTP path и неизвестного пути; PUT использует корректный query padding, XHTTP трафик продолжает передаваться. Остаются матрица на публичном bridge, ошибочная VLESS-авторизация и пользовательские сети; результаты сопоставить с контрольной сетью и базлайном.
- [x] T008 [US1] Удалить `mimic_preset`, aliases и неявное legacy-наследование Host/SNI из parser, config и installplan. Зафиксировать тестами, что поле и aliases отклоняются до применения, а актуальный spec сохраняет штатный XHTTP профиль (FR-002, FR-014).

## Phase 4 — US2. Скорость и задержка

- [ ] T009 [US2] Подтвердить фиксированный Xray-профиль в `internal/config/xray_helpers.go` и `internal/config/xray_profile.go` по [FixedXrayProfile](data-model.md#fixedxrayprofile) (FR-004, SC-002). Проверить `ValidateJSON`, отсутствие пользовательских transport/XMUX/wire-tuning полей в принимаемых spec и фактическое число соединений на установленном узле; значения в коде сами по себе не доказывают производительность.
- [ ] T010 [US2] Сравнить текущий фиксированный профиль и контроль по C1 через `cmd/ultra-bench/` (FR-003–FR-004, SC-002). Измерить эффект XMUX без пользовательского переключателя, включая повтор под нагрузкой через 10 минут; при отсутствии выигрыша решение о фиксированных параметрах принимается через изменение кода и повторную приёмку.

## Phase 5 — US3. Стабильность на слабых узлах

- [x] T011 [US3] Проверить отсутствие синхронного PostgreSQL на пути передачи. Замерить contention и транзакции локального резерва в `internal/proxy/traffic_meter.go` и хранилище по [TrafficBatch](data-model.md#trafficbatch) (FR-005, SC-003).
- [x] T012 [US3] На реальном Xray-туннеле проверить новые и уже активные TCP-потоки во время блокировки SQL, отказа dial пула доставки и восстановления; подтвердить сохранение очереди, повторную доставку и сверку расходов в `cmd/ultra-relay/combined_load_integration_test.go` на изолированной схеме. Cache-only fixture отдельно подтверждает работу с ранее подтверждённым lease при недоступном control DB; его refresh/lease semantics не заменяют проверки T005 (FR-005, SC-003).
- [ ] T013 [P] [US3] Проверить sandbox и лимиты relay/реплики в `deploy/ansible/roles/` (FR-007, SC-003). На тестовом узле проверить рестарт, сохранение журнала, лимиты и работу под нагрузкой по C3.
- [ ] T014 [US3] Снять профиль простоя на тестовом узле и сверить health-apply, активные пробы и quota cadence в `cmd/ultra-relay/runtime.go` (FR-007, SC-003). Локально прогретый prepaid `Reserve` проверяет lease, expiry квотных строк и journal threshold из памяти без bbolt-транзакции; direct authorization использует account/period индекс. Сценарии и benchmarks — в quickstart. На узле для каждой оптимизации проверить задержку обнаружения отказа, применение квоты, обновление lease, CPU/RSS и RTT; замерить повторно после T005. Локальный выигрыш не закрывает полевую часть.
- [x] T039 [US3] Сгруппировать проверки доступности квот для всех user×exit одной операции `applyLocked` в один bbolt read transaction с декодированием общих строк один раз; индивидуальные ошибки строк должны затрагивать только соответствующие пары, а ошибка транзакции — все пары. Сохранить математику резервов, lease/expiry и аварийные лимиты; принять семантику quota/runtime регрессиями до замера T014. `RemainingMany` и обработка ошибок приняты тестами `internal/runtimestate`; полевая CPU/RTT-приёмка остаётся в T014.
- [x] T040 [US3] Сохранить Go symbol table и DWARF во всех локальных и release build-целях, чтобы relay-профиль можно было символизировать после выкладки; проверить архитектурные артефакты и размер комплекта релиза. Оба relay ELF (amd64/arm64) и полный `release-dist` проверены; `nm` и `readelf` подтвердили `main.main`, `.debug_info` и `.debug_line`. Не добавлять публичный pprof listener; будущие профили собирать только через согласованный закрытый способ.
- [ ] T015 [P] [US3] Сравнить TCP sysctl-кандидаты на disposable test host, зафиксировать идемпотентность и влияние на целевые пути; вносить настройки только при подтверждённом улучшении и воспроизводимой Ansible-зависимости (FR-007, SC-003).

## Phase 6 — US4. Плановое обновление

- [x] T016 [US4] Описать preflight, критерий совместимости и сохранение предыдущей версии в `docs/development.md` по [DeploymentCandidate](data-model.md#deploymentcandidate) (FR-008). Сверить текущий manual deploy и закрепить отдельные команды подготовки/активации для обновления работающего контура.
- [ ] T017 [US4] Довести существующий `ultra-install manual-update-prepare/apply` в `cmd/ultra-install/`: перед каждым переключением exit подтверждать работоспособность альтернативного выхода; обычный rolling update разрешать только для уже согласованной XHTTP fleet. Тест `test_prepare_rejects_grpc_installed_spec_at_candidate_check_before_mutation` закрепляет отказ gRPC active spec до service stop; миграция старой fleet на XHTTP проводится отдельно ещё установленными совместимыми binaries, с проверкой bridge↔exit до нового candidate. Зафиксировать wire-совместимость конкретной смешанной пары XHTTP версий и откат при позднем failed gate, сохраняя journal и закрывая fence при неопределённом исходе (FR-008–FR-009, SC-004).
- [ ] T018 [US4] Репетировать существующие `manual-update-prepare/apply` на многосерверном тестовом стенде: успешное обновление, недоступный альтернативный выход, несовместимый кандидат и отказ после переключения. Непрерывным реальным клиентом измерить перерыв и восстановление, включая активный поток; уточнить предел до production (FR-009, SC-004). Локальные `TestManualUpdateInventoryIncludesEveryManagedVultrExit` и `TestManualUpdateSequencePreparesThenActivatesExitsAndBridge` подтверждают включение нескольких enabled Vultr-managed exits вместе со static exits, подготовку всего списка, поочерёдную активацию exits перед bridge и проверку альтернативы; репетиция и rollback на многосерверном стенде остаются открытыми.
- [x] T036 [US4] Синхронизировать верхнюю границу схемы в release manifest с последней нумерованной миграцией (сейчас 028), оставить отдельную ручную миграцию 26→28 и закрепить соответствие проверкой release assets (FR-008).

## Phase 7 — US5. Удаление Reality

- [x] T019 [US5] Удалить compatibility digest/identity ветки, требуемые только для опущенного Reality-блока. Оставить строгую проверку идентичности текущей схемы и тесты на отсутствие обхода migration guard (FR-010).
- [x] T020 [P] [US5] Удалить Reality из projection/render/reuse и subscription profile; spec с Reality-полями должен получить явную ошибку до применения. Проверить текущий XHTTP JSON закреплённым Xray (FR-010–FR-011).
- [ ] T021 [US5] До любой production-выкладки сформировать безопасный enum/presence отчёт по активной и recovery-конфигурации; при наличии Reality подготовить явное обновление конфигурации и сохранить точные средства rollback. Закрыть задачу только после подтверждения XHTTP подписки и отсутствия Reality listener на целевом контуре (FR-015, SC-005).
- [x] T022 [US5] Удалить публичные Reality transport branches, ключи и defaults из `internal/config/` и вызывающих компонентов; старые Reality spec отклонять до применения. Сохранить поле порта exit (FR-011).
- [x] T023 [P] [US5] Удалить примеры и служебные инструменты Reality в `deploy/`; обновить recovery и пользовательскую документацию так, чтобы она описывала только текущую схему (FR-011, FR-015).
- [x] T024 [US5] Проверить, можно ли убрать Reality module replace. `go mod graph` подтверждает, что модуль остаётся зависимостью Xray; `docs/development.md` фиксирует ABI Vision на `Conn.rawInput`, поэтому replace сохраняется до подтверждённого upstream-исправления. Feature-level Reality support удаляется отдельно (SC-005).
- [ ] T025 [US5] Зафиксировать единственный поддерживаемый вход и отказ от Reality в `docs/adr/`; повторить приёмку XHTTP подписки, входа и отката по quickstart (SC-005).

## Final Phase — Verification & polish

- [x] T026 [P] Перенести аудит и способ замеров в `docs/development.md`. Вынести GORM и библиотеку бота в отдельные задачи (FR-012).
- [x] T027 Выполнить актуальную матрицу `docs/development.md` с ValidateJSON, go build/test, harness-check и Ansible-проверками. 2026-12-18: `make test`, `make vet`, `make lint`, `make test-ui`, `make test-ansible`, `make harness-check`, `make dev-db-test` и release asset validation прошли; disposable PostgreSQL для DB suite остановлена. `make test` запускался с `DATABASE_URL` unset, DB integration подтверждена отдельно только на `ultra_test`.
- [ ] T028 Сверить все критерии SC-001–SC-007 и записать результаты по `specs/001-relay-perf-hardening/quickstart.md`. Публикация и production применяются после репетиции и авторизации.
- [ ] T038 Актуализировать `go.mod`, `go.sum` и release/build toolchain до последних совместимых стабильных версий; отдельно обновить Go toolchain, Xray-core и `golang.org/x/net`. Проверить upstream исправление HTTP/2 dial coalescing после `x/net v0.59.0` и воспроизвести ограничение физических соединений для закреплённого Xray в режиме tunnel `stream-up` при завершённом и зависшем TLS handshake. Локально `TestTunnelXmuxPhysicalConnections` проверяет отрендеренный pinned Xray bridge outbound: 16 параллельных stream-up сессий остаются в пределах XMUX cap 1/2 при завершённом и зависшем TLS; `-count=10` и race `-count=3` прошли. Причинность upstream исправления и полевые RSS/скорость остаются открыты. Повторно проверить rendered profiles, T009–T010 и T030; зафиксировать все обновлённые версии и обоснование любого оставленного старого модуля.

## Dependencies & execution

- T001–T002 параллельны. T003 следует за T002 и T037. T004–T005 могут выполняться независимо от снятия базлайна на неизменённой версии.
- T003 и T005 открывают проверку кандидатов. MVP — безопасный refresh и базлайн US1 со штатным XHTTP (T006–T007).
- US2 зависит от T006. US3 может идти параллельно US2 при независимых прогонах. US4 следует за T005 и использует C1–C3 для приёмки.
- T019–T020 удаляют compatibility code локально. T021 остаётся production gate: не выполнять выкладку до безопасной проверки активной/recovery схемы и отдельного предупреждения владельца. T018 проверяет rollback на тестовом стенде.
- Не объединять неподтверждённое изменение транспорта, исправление автономности и новый путь выкладки в один production-кандидат.
- US6: T031 разрешает T032 без изменения сетевого поведения. T030 сравнивает только выбранный XHTTP профиль с T003 baseline и принимает решение о пригодности; gRPC не нужен как контрольный транспорт. T033 — безопасный active/recovery конфигурационный gate перед production, а не повод сохранять legacy ветки. T034 требует T030 и T018. Production-конфигурации этим локальным этапом не меняются.

- [x] T029 [P] Подготовить локальную disposable PostgreSQL для DB integration tests (`scripts/dev-postgres.sh`, `make dev-db-*`, `docs/development.md`). Проверить полный внутренний DB suite на ней.

## Phase 8 — US6. Один межузловой транспорт

- [ ] T030 [US6] Проверить выбранный bridge→exit SplitHTTP `stream-up`/HTTP2 на тестовом стенде по одно- и многопоточной скорости, p50/p95 RTT, CPU/RSS, восстановлению соединения и согласованной сетевой матрице. Сравнить с T003 baseline; gRPC не собирать и не оставлять как контрольный вариант. Проверить фактически отрендеренный профиль через `internal/config/` и записать результаты в `research.md`; если XHTTP не проходит критерии, production-выпуск блокируется до отдельного решения владельца. Не заявлять гарантированный обход блокировок.
- [x] T031 [US6] Инвентаризировать parser defaults, tracked bridge/exit spec-примеры и recovery projection на предмет legacy preset/transport, не публикуя инфраструктурные значения. Записать только схему совместимости в `research.md`; закрытые архивы не читать.
- [x] T032 [US6] Удалить оставшиеся `mimic_preset`/alias parsing, legacy normalization shim и неявную Host/SNI identity из config/installplan; тестами доказать ранний отказ старых spec и успешную валидацию текущей схемы (FR-014, SC-007).
- [ ] T033 [US6] Перед production cutover получить безопасный enum/presence отчёт по активному и recovery transport/schema; не выводить поля со значениями, секреты, хосты, адреса, токены или ключи. Наличие gRPC, Reality или `mimic_preset` блокирует cutover до явного обновления (FR-015, SC-006–SC-007).
- [x] T034 [US6] Удалить bridge→exit gRPC renderer/model/validation и ветки тестов в `internal/config/` и `internal/installplan/`; старый `tunnel_transport=grpc` должен завершаться явной диагностикой до применения (FR-013).
- [ ] T035 [US6] Обновить генерацию штатных конфигураций, `docs/censorship-resistance.md`, `docs/architecture.md`, installplan/Xray tests и ADR; подтвердить одну пару bridge/exit на pinned Xray JSON и результаты T030 (FR-013, SC-006).

## Locked staged release plan

**Release scope:** include all changes already implemented in the current candidate. Do not extract a performance-only or UI-only binary from this checkout: relay, bot, installer, parser, and recovery changes use the same current schema. The Mini App UI change is a required pre-production deliverable; its implementation is tracked in [feature 004](../../004-miniapp-activity/tasks.md).

This combined artifact scope follows the owner's instruction to ship every already implemented change. It does not expand the acceptance scope of this feature: GORM removal and Telegram client replacement remain independently specified and gated by [feature 002](../../002-remove-gorm/tasks.md) and [feature 003](../../003-telegram-client/tasks.md). Their task suites must remain fully accepted for their code to stay in the combined candidate; the relay-specific criteria below do not claim those migrations' acceptance.

### Stage A — Complete candidate and prove visible changes

1. Complete T003 on the deployed baseline, using the direct SSH route outside Happ. Keep the report outside Git.
2. Finish the performance work and T014 against the same workload. The production profile attributes material CPU to the per-second `applyLocked`/`Remaining` path and quota authorization. The prepaid `Reserve` fast path is implemented, but no end-to-end production improvement is proven yet. Reduce the measured `applyLocked` work without weakening lease freshness, quota, or failure detection; compare CPU, RSS, throughput, and p50/p95 RTT with T003.
3. Implement and accept the Mini App UI feature. Bring the member and VPN-access paths to a consistent, clearly labelled view of traffic and IP-activity metrics; verify the data source and time windows in both paths before presenting them as equivalent.
4. Build and verify one complete release candidate containing all implemented code and documentation changes, including separately accepted GORM→SQLC and Telegram client replacement, retired-transport removal, relay/runtime-state changes, and installer changes. Verify the separate feature task lists 002 and 003 alongside this feature's own gates.
   The candidate uses Go 1.27.5, Xray-core 26.11.9, and `golang.org/x/net` 0.65.0. Recovery runtime selection must continue accepting authenticated archives whose lock pins pip 25.3 as well as current archives; compatibility tests are authored, while actual offline restore remains a gate. Recovery operators must use age 1.4+ because age 1.4 creates post-quantum identities by default; confirm both backup and restore tool versions and rehearse decrypting a candidate archive before production.

### Stage B — Test the complete candidate before production

Complete T007, T009–T010, T013, T017–T018, T021, T025, T030, T033, T035, T038, and T028. T014 must demonstrate that the performance goal is met before this stage passes. T009–T010 remain required: the accepted R3 decision includes fixed tunnel XMUX to pursue aggregate throughput without parallel TLS sessions; keep its actual performance as an open measurement gate.

The manual-update binary flow does not apply the changed systemd or Nginx Ansible templates. T013 must therefore verify the templates on a test host and rehearse an explicit Ansible reconciliation with rollback as part of this candidate. A binary/spec activation alone does not count as deploying those changes.

If the active or recovery schema still contains Reality, gRPC, or `mimic_preset`, stop before activation. Migrate it using a compatible installed version, verify both peers and recovery state, then re-run the schema gate. Do not combine an unverified protocol migration with the new candidate activation.

### Stage C — Intermediate production rollout

After Stage B passes and production activation is separately authorized, use `ultra-install manual-update-prepare` and `ultra-install manual-update-apply` with the committed candidate and full inventory. Prepare and back up every target, activate exits one by one and the bridge/bot last, and let the supported flow roll back activated targets in reverse order when a gate fails. Reconcile systemd/Nginx Ansible templates only through the rehearsed test-host procedure. Do not use `make deploy` for this staged release: it is the separate destructive full-replacement path. Measure reconnect duration and availability with a continuous client probe; record post-release CPU, RSS, throughput, p50/p95 RTT, and UI acceptance against Stage A.

### Deferred beyond this release

- **T015:** defer TCP sysctl experimentation. No new host-role sysctl candidate is present in the current diff; this work is not required to accept the current release. Revisit only with a measured target-path benefit and a disposable test host.

Do not defer T003, T007, T009–T010, T013–T014, T017–T018, T021, T025, T028, T030, T033, T035, or T038. T038 dependency/toolchain refresh is implemented in the candidate; its compatibility and tunnel acceptance checks remain open.
