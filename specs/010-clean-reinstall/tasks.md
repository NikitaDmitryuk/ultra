---
description: "Implementation tasks: bounded clean reinstall on existing VPS"
---

# Tasks: Простая очистка и переустановка Ultra

**Input**: `/specs/010-clean-reinstall/`

**Prerequisites**: [plan.md](plan.md), [spec.md](spec.md), [research.md](research.md), [data-model.md](data-model.md), [contracts/reinstall.md](contracts/reinstall.md), [quickstart.md](quickstart.md)

**Tests**: обязательны, сначала негативные/контрактные тесты, затем реализация и отдельная реальная lab-приёмка. Это будущие задачи; никаких remote production действий без нового поручения.

**Organization**: US1 — подготовка без простоя; US2 — безопасная переустановка; US3 — публикация после VPN. Все P1, по порядку зависимости. `[P]` означает разные файлы и отсутствие незавершённых зависимостей внутри данного набора. Пути новых файлов — предполагаемые, не существующие инструменты.

## Phase 1: Setup (Shared Infrastructure)

- [ ] T001 Зафиксировать base commit и dirty/untracked inventory, согласовать с владельцем пересекающиеся изменения `cmd/ultra-install/production_replace_*`, `cmd/ultra-install/live_exit_ping*`, `internal/deployansible/{lifecycle,local,rebuild_fence,service}*`, DNS recovery scripts и docs по plan.md; не удалять/перезаписывать/коммитить чужие файлы; если решение не получено, ограничить только непересекающуюся разработку.
- [X] T002 [P] Создать локальный test harness `scripts/test-clean-reinstall.py` с временным workspace и fake SSH/provider/DB adapters; запрещать реальные production endpoints, тестовые ключи только synthetic.
- [ ] T003 [P] Подготовить изолированный lab runner `scripts/test-clean-reinstall-lab.py` по quickstart.md: отдельные SSH/systemd/cgroup v2 VM, test PostgreSQL/standby, static и managed, внешний исполнитель, fake provider/DNS, отдельный клиент, snapshots. Если нет выделенного стенда/разрешения — зафиксировать blocker приёмки, не использовать production.

## Phase 2: Foundational (Blocking Prerequisites)

- [ ] T004 Определить командный interface и private workspace в `scripts/clean-reinstall.py`, по contracts/reinstall.md: отдельные подкоманды, статусы и error categories, local serialization, explicit approval only, no force/pass-through, sanitized output; реализовать `Run.scopeCandidate`, `Run.status`, `Run.evidence` согласно data-model.md; ledger не авторизует remote effects.
- [ ] T005 [P] В `cmd/ultra-install/clean_reinstall_scope.go` задать строгую модель `Scope.targets`, `Scope.protected`, `Scope.exclusivity` из data-model.md; раздельный inventory writer scope и cleanup scope, отклонять primary/managed/aliased/unknown targets; тесты `cmd/ultra-install/clean_reinstall_scope_test.go`.
- [ ] T006 [P] Добавить `internal/db/existing_schema.go` и `internal/db/existing_schema_test.go`: read-only compatibility check без db.Open/migrate на точной версии и критической структуре/правах, mismatch и отсутствие таблиц fail closed; implement `Candidate.schema` из data-model.md, тесты на отдельной PostgreSQL. Не менять migrations/SQLC output.
- [ ] T007 [P] Реализовать reusable host transport `cmd/ultra-install/clean_reinstall_ssh.go` и тесты `cmd/ultra-install/clean_reinstall_ssh_test.go`: `Scope.transport` из data-model.md, проверка pinned identity, физического binding/route для всех SSH включая Ansible и DB path, TOFU только отсутствующего pin после explicit approval, no fallback. Не менять global SSH policy или реальные маршруты.
- [ ] T008 Завершить foundational review: проверить отсутствие mutation paths в read-only helpers, согласованность schema expectations и candidate manifest, fail-closed contract и изолированность тестов в `scripts/test-clean-reinstall.py`, `cmd/ultra-install/clean_reinstall_*_test.go`; до US1 не считать подготовку operationally available.

**Checkpoint**: shared helpers проверены локально; нет доступной destructive команды.

## Phase 3: User Story 1 — Подготовка без простоя (P1)

**Goal**: подготовленный immutable комплект и конкретные blockers при работающем VPN.

**Independent Test**: quickstart scenario 1, контроль трафика/remote write count и private inputs.

### Tests for US1

- [ ] T009 [P] [US1] Контрактные negative tests prepare/inspect/status в `scripts/test-clean-reinstall.py`: старый/отсутствующий receipt не требуется, state change и ошибочный scope/route/schema блокируют apply, ни одной remote mutation в prepare/inspect, no secrets/permissions leak.
- [ ] T010 [P] [US1] Добавить lab case непрерывного трафика и неизменности служб в `scripts/test-clean-reinstall-lab.py`, включая настоящий SSH и incompatible schema fixture; не запускать на production.

### Implementation for US1

- [ ] T011 [US1] Реализовать `prepare` в `scripts/clean-reinstall.py` с проверенным build/render/manifest и frozen config: `Candidate.release`, `Candidate.inputs` из data-model.md; повторное использование старого непроверенного release запрещено, canonical install.config неизменён, candidate private 0600; сделать локальный make target `Makefile` только для подготовки.
- [ ] T012 [US1] Реализовать read-only discovery `cmd/ultra-install/clean_reinstall_observe.go`: current/previous inventory из private snapshots, primary identity/schema, DB/tunnel/standby prerequisites, static route pin/UUID, actual unit/layout/external sources, physical SSH. Реализовать `Observation.kind`, `Observation.writers`, `Observation.ownedObjects` согласно data-model.md с безопасным unknown. Исторические/former hosts проверяются как писатели, не автоматически добавляются в очистку.
- [ ] T013 [US1] Реализовать read-only snapshot provider/DB в `cmd/ultra-install/clean_reinstall_managed.go`: `ManagedBinding.route`, `ManagedBinding.operation`, `ManagedBinding.outcome` из data-model.md, cloud operations/routes, identity/pin sources, pending/unknown action and linkage blockers; не вызывать mutating provider API, не считать old receipt авторитетным.
- [ ] T014 [US1] Интегрировать `inspect`/`status` в `scripts/clean-reinstall.py` с Go helpers и перечислением actionable blockers; `Run.evidence` из data-model.md сохраняет sanitized reasons и frozen scope; reobserve/reapproval on changed input. Проверить отсутствие remote writes трассировкой.
- [ ] T015 [US1] Выполнить T009–T010 на локальных fixtures и доступном выделенном стенде, зафиксировать исходы по `quickstart.md` и `scripts/test-clean-reinstall-lab.py`; отсутствие реальных lab checks явно blocker. Не включать мутацию до готовности US2.

**Checkpoint**: можно безопасно готовиться и инспектировать отдельно; не переустанавливает Ultra.

## Phase 4: User Story 2 — Безопасная очистка и переустановка (P1)

**Goal**: восстановить VPN на существующих VPS без legacy receipt, сохранив primary и managed identity, с безопасной остановкой при неопределённости.

**Independent Test**: prepared fixture или US1 outputs плюс quickstart scenarios 2, 3, 5, без зависимости от публикации.

### Tests for US2

- [ ] T016 [P] [US2] Regression tests для владения unit/paths и остановки в `cmd/ultra-install/clean_reinstall_fence_test.go`: неизвестные units, timers/sockets/path activation, jobs/cgroup descendants, detached external workers, repeat/reboot, wrong owner, symlink/hardlink/bind alias, protected paths, unknown source, new-vs-old runtime. Запрещено снимать старый gate в тесте ради успеха.
- [ ] T017 [P] [US2] Тесты namespace и stale dispatch в `internal/deployansible/clean_reinstall_test.go`: локальный lock, живой legacy worker, old remote/unreachable writer, receipt missing/corrupt, old dispatcher пытается стартовать после изоляции, новый namespace не использует старый; не подменять доказательство отсутствия чужих root.
- [ ] T018 [P] [US2] Тесты no-migrate startup и delayed provider/re-enable в `cmd/ultra-relay/clean_reinstall_test.go`: `db.Open` обходится только safe existing schema path, несовместимость при reconnect блокирует доступ, pending/unknown не продвигаются до verified activation, обычная работа VPN/DB data сохраняется.
- [ ] T019 [P] [US2] Тесты orchestration и fault injection (lost SSH reply до/после мутации, killed local parent, surviving remote execution, provider accepted request, concurrent apply, changed scope, partial install, retry new runtime) в `scripts/test-clean-reinstall.py`; assert no blind destructive replays and unknown external effects, no cleanup after candidate starts.
- [ ] T020 [P] [US2] Тесты preserve-only Ansible для `scripts/test-clean-reinstall-ansible.py`: отсутствие primary DDL/import/provision/authorization changes, активация только после verified unit handoff, сохранение route/keyring/TLS, no provider/DNS changes, no auto fleet/publish; check Xray config validation. Синтетика не заменяет real systemd.

### Implementation for US2

- [ ] T021 [US2] Реализовать договор exclusive maintenance и pre-mutation checks в `scripts/clean-reinstall.py` (`Scope.exclusivity` из data-model.md): подтверждённый owner, external source isolation, full park observation после прекращения writers, explicit manual stop if ambiguity. Не требовать успешного legacy receipt. Approval и local lock не считаются защитой от независимого root.
- [ ] T022 [US2] Вывести точный role-specific список единиц и допустимых объектов из `deploy/ansible/roles/` и поддерживаемых исторических layouts; implement verified unit/activation inventory and stop barriers в `cmd/ultra-install/clean_reinstall_fence.go` и `Observation.writers` из data-model.md. Проверить ownership, effective unit/drop-ins/dependencies, real queued jobs/cgroups/descendants; оператор останавливает неопределённые процессы; primary automation only, никогда DB/SSH, сохранять tunnel/replica. Barrier survives reboot and prevents old restart until candidate handoff.
- [ ] T023 [US2] Реализовать повторное provider/DB согласование в `cmd/ultra-install/clean_reinstall_managed.go`: `ManagedBinding.operation`, `ManagedBinding.outcome` из data-model.md, не завершать maintenance cleanup evidence/worker activation пока delayed create/delete/DNS/firewall/deploy/gaming effects неизвестны; manual reconciliation separately authorized. Сохранить operation-to-exit mappings/pins и данные до isolation; никакого auto create/delete/retry.
- [ ] T024 [US2] Реализовать ограниченную host-local изоляцию/cleanup `cmd/ultra-install/clean_reinstall_cleanup.go`, `Observation.ownedObjects`, `Observation.kind` и `Scope.protected` из data-model.md; проверять ancestry/object identity/mount and aliases перед действием под подтверждённым локальным удержанием границы; не рекурсировать по неизвестным деревьям; отдельные preserved inputs/evidence; при unknown оставить закрытым. Не менять старый `replacementHostProgram` gate.
- [ ] T025 [US2] Реализовать isolation старого локального/remote execution namespace и fresh compatible namespace в `internal/deployansible/clean_reinstall.go` с явной проверкой полного stop/exclusivity, audit `local.go`, `execution_*`, `replacement_reservation.go`, `deploy/ansible/controller.py`; старые gates/receipts не подделывать, old dispatch не может попасть в новый контур; retirement только известных исполнителей; неизвестный blocker требует оператора.
- [ ] T026 [US2] Интегрировать existing-schema connection в `cmd/ultra-relay/runtime.go`, `cmd/ultra-relay/monitor_access.go`, `cmd/ultra-relay/static_budgets.go` и остальные startup/reconnect consumers, audit bot/roles; не менять fresh install migrations, ensure persisted candidate mode across all restarts, read-only schema admission before usable pool, fail closed on incompatible schema. Использовать T006, без нового SQL migration.
- [ ] T027 [US2] Выделить существующий render/Ansible subset в `cmd/ultra-install/clean_reinstall_install.go` и `deploy/ansible/playbooks/clean-reinstall.yml`: reuse `bootstrap_preserve_primary.go`, certificate/route/tunnel/standby preservation и role-specific install. Audit actual role operations, no DB provisioning, monitor restoration or DNS mutation by default, no hidden migrations or lifecycle actions; missing prerequisites require separately approved repair. Не прямой legacy bootstrap bypass.
- [ ] T028 [US2] Реализовать stage/install/activate handoff в `deploy/ansible/roles/relay/tasks/main.yml`, `deploy/ansible/roles/controller/tasks/` и `deploy/ansible/roles/bot/tasks/main.yml` через узкие role changes or dedicated clean path; проверять новый unit/binary/spec/digest/effective state и снять только принадлежащую ему barrier, distinguish partial from active under observation; publication off, старые процессы не возвращаются. Generic adopt/upgrade behavior unchanged.
- [ ] T029 [US2] Реализовать pre-activation fleet mutation pause и controlled enable в `cmd/ultra-relay/cloud.go`, `cmd/ultra-relay/` соответствующих lifecycle/gaming workers и `internal/cloud/service.go` если необходимо: сохранённый режим при restart, закрыты background и user mutation entrypoints до re-observed binding/reconciliation; VPN работает; новый workers/controller используют only new namespace. Не ослаблять обычные cloud service guards.
- [ ] T030 [US2] Реализовать `verify` в `cmd/ultra-install/clean_reinstall_verify.go` и integrate `scripts/clean-reinstall.py`: per static/managed route forced data probe with actual egress/no fallback, real public listener, subscription and bot/Mini App, retained schema/tunnel/replica/system ID, expected pins and DB bindings; fail if one route missing. Verify ordinary automation usable only after T029; record partial if paused.
- [ ] T031 [US2] Реализовать `apply` и resume decision orchestration в `scripts/clean-reinstall.py`: ordered full park stop → reconciliation → scoped cleanup → verified install static/existing managed compatibility → bridge/bot with publish off → verify VPN → controlled fleet activation; `Run.status`, `Run.evidence` из data-model.md. Re-observe actual outcome before every mutating retry, no automatic rollback, stop on unreconciled effects or unknown, no destructive phase after candidate active. Restore access before optional ping.
- [ ] T032 [US2] Расширить `scripts/test-clean-reinstall-lab.py` сценариями T016–T020 на реальном выделенном SSH/systemd/PostgreSQL стенде, включая все stage fault injections и provider delayed effects. Запустить unit/Ansible regressions и lab за отдельным разрешением, измерить простой, сравнить DB schema/data и protected objects, проверить no provider actions, не выдавать mocked tests за lab.

**Checkpoint**: US2 functional VPN on retained VPS topology, with publish off; no deployment approval until lab acceptance. Incompatibility and unknown effects are explicit stops, not failure to meet supported happy path.

## Phase 5: User Story 3 — Публикация Happ после VPN (P1)

**Goal**: запрошенная публикация включена только после per-exit VPN tests; separate partial success and config correspondence.

**Independent Test**: healthy isolated VPN fixture with publication disabled; scenario 4 of quickstart.

### Tests for US3

- [ ] T033 [P] [US3] Добавить `cmd/ultra-install/clean_reinstall_ping_test.go`: static and managed route failure, fallback invalid, host/route changed, unknown completion, existing managed identity untouched, no publication before proofs, repeated publish after response loss observes actual state, no provider recreation.
- [ ] T034 [P] [US3] Добавить `scripts/test-clean-reinstall.py` cases publication refused/partial and config 0600 consistency; no auto cleanup/reinstall on ping failure, desired flag explicit, no stale candidate config replacement.

### Implementation for US3

- [ ] T035 [US3] Реализовать narrow same-identity managed ping compatibility update и per-route ping checking в `cmd/ultra-install/clean_reinstall_ping.go`; оценить существующие `production_replace_exit_ping*.go`, `live_exit_ping*.go`, `manual_update_verify.go` только после T001; reuse probes, не импортировать старый distributed lease/receipt path автоматически; re-observe effects after interruption, retain VPN and identities.
- [ ] T036 [US3] Реализовать `publish` в `scripts/clean-reinstall.py`, используя T030/T035 и fresh exclusive scope, actual config state, proof всех routes, no premature publication or hidden failure. Проверить real subscription and actual Happ ping endpoint по каждому маршруту, controlled disable только если outcome доказан и authorized; otherwise manual stop/partial; без повторной очистки.
- [ ] T037 [US3] Реализовать final config reconciliation `scripts/clean-reinstall.py`: после фактической проверенной установки согласовать изменения canonical `install.config` 0600 с explicit operator intent, preserve previous inventory and separate candidate; не подменять canonical candidate silently, если config изменился с начала — конфликт; explicit partial VPN-only result not full success if ping requested, `Run.evidence` data-model.md.
- [ ] T038 [US3] Выполнить scenario 4 на `scripts/test-clean-reinstall-lab.py` с реальным клиентом/подпиской, раздельным static и managed flow, negative probe and interrupted publish; time-to-VPN and time-to-publication recorded, canonical fixture mode verified. Недоступность Happ client означает incomplete final acceptance.

**Checkpoint**: все requested service functions и публикация проверены независимо, либо явный blocked/partial status.

## Phase 6: Polish & Cross-Cutting Concerns

- [ ] T039 Проверить сквозные границы с independent ordinary reviewer на стабилизированном diff (primary/schema, old writers incl external, ownership, provider effects, resume, ping), review findings resolve in scoped cycle; files `scripts/clean-reinstall.py`, `cmd/ultra-install/clean_reinstall_*.go`, `internal/deployansible/clean_reinstall.go`, `deploy/ansible/playbooks/clean-reinstall.yml`. Не считать code-reviewed за operationally tested.
- [ ] T040 Выполнить по `docs/development.md` narrow tests, `env -u DATABASE_URL make test`, `make vet`, `make lint`, `make test-ansible`, affected ansible-lint/syntax, `make harness-check`, and real dedicated DB checks with explicit lab DSN. Run `scripts/test-clean-reinstall-lab.py` only on designated lab; collect results for SC-001..005 in handoff; unresolved permission/availability blocks acceptance.
- [ ] T041 Только после T039–T040 and owner decision on baseline/new supported path переключить `Makefile` штатный deploy на проверенную реализацию; прежний destructive gate не открывать, не создавать альтернативный unsafe путь; update `docs/production-replacement.md`, `docs/rebuild-non-db.md`, `docs/happ.md`, `docs/development.md` по фактически подтверждённому контракту. Отдельные stage entry points остаются; legacy removal вне scope. Повторить narrow entrypoint/operation mapping, Ansible checks и `make harness-check` для конечного diff, получить review изменения штатного входа. Никакой actual deploy.
- [ ] T042 Итоговый handoff по `specs/010-clean-reinstall/quickstart.md` и `specs/010-clean-reinstall/spec.md`: trace FR/SC→tasks→results; подтвердить существующие чужие изменения сохранены; перечислить skipped checks, remaining readiness blockers; без commit/push/production SSH до отдельного поручения.

## Dependencies & Execution Order

- Setup T001–003 → Foundation T004–008 → US1 T009–015 → US2 T016–032 → US3 T033–038 → integration/quality T039–042.
- US1 preparation can be used without US2/US3. US2 independently tested with prepared fixture; depends on shared scope/candidate/observation implementation and integration US1, not US3. US3 independently tested with pre-established healthy VPN fixture, integrates US2 verified output. Never enable apply based only on US1.
- T021 → T022 → T023 (fresh post-stop reconciliation) → T024 → T025; T026 before any application startup; T027 → T028 → T029 → T030 (verify API) → T031 (orchestration consumes T030 verify before any automation enable). T029 supplies disabled-by-default admission and explicit enable operation; T031 executes enable only after fresh proof. External effect blockers precede cleanup of evidence and new writer activation, not just publication.
- T033–034 tests before US3 implementation. T035 + T030 → T036 → T037 → T038.
- T041 production-default switch depends on all real acceptance and owner decision; not granted by planning.

### Parallel Opportunities

- Setup T002/T003 independent after scope coordination T001. Foundational T005/T006/T007 independent after T004.
- US1 T009/T010 independent; T011–014 sequential integration. US2 T016–020 independent test files; stop/cleanup/namespace and bootstrap/activation work require staged review and shared boundaries checked sequentially. US3 T033/T034 independent; integration sequential. No delegation requested during planning.

### Implementation Strategy

1. MVP **preparation**: finish US1 with no mutation, demonstrate on active lab VPN.
2. MVP **reinstallation**: US2 + real lab acceptance, with Happ publication off; usable VPN but not complete requested feature if publication desired. No destructive deployment with only unit tests or unavailable lab.
3. US3 completes the feature; validate independently and integrate with US2. Then full acceptance, no deployment in this task.
4. Avoid broad refactoring, new protocol, changes to hot path, schema or topology. Resolve cross-component collisions with owner rather than blanket editing. No commits or branches without explicit approval. If any gate unsupported, pause and report specific missing fact/decision/measurement instead of making a bypass.
