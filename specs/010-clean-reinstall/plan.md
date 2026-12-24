# Implementation Plan: Простая очистка и переустановка Ultra на существующих VPS

**Branch**: `refactor/main-cleanup` (Spec Kit feature context `010-clean-reinstall`) | **Date**: 2026-12-23 | **Spec**: [spec.md](spec.md)

## Summary

Малый последовательный операторский скрипт с отдельной подготовкой, диагностикой, эксклюзивным окном обслуживания, подтверждённым прекращением старой автоматизации, ограниченной очисткой, установкой новой Ultra и проверкой на прежних bridge/static VPS. PostgreSQL primary и managed exit остаются на месте. Не продолжать старый deployment и не зависеть от его receipt/checkpoint; неизвестные эффекты согласовываются вручную. Защиту действующего `make deploy` не отключать ради тестов. Ввод новой поддерживаемой команды и переключение штатного входа — только после приёмки. Решения и отвергнутые альтернативы в [research.md](research.md).

## Technical Context

**Language/Version**: Go по `go.mod`, Python 3 stdlib, Ansible (имеющиеся зависимости).

**Primary Dependencies**: Linux/systemd cgroup v2, OpenSSH, PostgreSQL pgx/SQLC, installer/render/Ansible, Xray, существующий release manifest; никакого нового daemon/DB/lease broker.

**Storage**: прежняя PostgreSQL; частные frozen inputs и маленький операторский журнал scope/результатов; старые evidence и ключи вне нового execution namespace. Никакой новой DB схемы.

**Testing**: Go, Python unittest, Ansible lint/syntax/role tests; отдельный реальный Linux/systemd/SSH стенд, отдельная PostgreSQL и управляемый тестовый exit с provider simulator; реальные клиентские probe. См. quickstart.

**Target Platform**: поддерживаемые текущие Linux VPS bridge/static exits, выделенная primary и cloud exit без destructive cleanup.

**Project Type**: CLI/operator script + существующие installer/roles, не новый control plane.

**Performance Goals**: измерить простой VPN и время отдельно до публикации; нет выдуманного SLA, не менять hot path или включать дополнительные фоновые процессы.

**Constraints**: отсутствие эксклюзивности, несовместимость БД, неоднозначность identity/состояния, неизвестный внешний результат — stop. Без OS reinstall, новых production VPS, автоматического rollback, скрытого DDL. Подготовка без простоя. Выполнение production отдельно разрешается.

**Scale/Scope**: bridge, все static exits, сохранённые managed exits, primary, все прежние/external executors. Не удалять бывшие хосты автоматически: они входят в область прекращения старых записей, но не в cleanup без точного подтверждения текущей цели.

## Constitution Check

*Pre-design Gate*: pass для проекта: горячий путь и публичный transport не меняются (I–II), нет дополнительного daemon/ресурсов (III), схема и SQLC сохранены (IV), реальные проверки являются acceptance gates (V), production не затрагивается и сохраняется приватность (VI). Все три истории независимо проверяются. Если потребуется горячий путь/публичный transport — отдельное изменение с baseline и оценкой ТСПУ, не часть текущей реализации.

## Project Structure

### Documentation (this feature)

```text
specs/010-clean-reinstall/
├── spec.md
├── checklists/requirements.md
├── plan.md
├── research.md
├── data-model.md
├── contracts/reinstall.md
├── quickstart.md
└── tasks.md
```

### Source Code (repository root, proposed)

```text
scripts/clean-reinstall.py                  # новый краткий операторский orchestrator
scripts/test-clean-reinstall.py             # unit/contract/fault fixtures
scripts/test-clean-reinstall-lab.py         # явно выделенный integration lab runner
cmd/ultra-install/clean_reinstall*.go       # узкие проверяемые адаптеры existing render/SSH/verification
cmd/ultra-install/bootstrap_preserve_primary.go
internal/db/                               # проверка existing schema без migrate
cmd/ultra-relay/                            # no-migrate runtime + fleet admission disabled until activation
internal/cloud/                            # существующая state machine, не переписывать
internal/deployansible/                    # границы dispatch и свежего namespace
deploy/ansible/playbooks/clean-reinstall.yml # новый ограниченный reuse ролей
deploy/ansible/roles/                       # только требуемые точечные изменения
Makefile                                    # безопасные local prepare/test и, позже, штатный путь
docs/production-replacement.md; docs/rebuild-non-db.md; docs/happ.md; docs/development.md
```

**Structure Decision**: Python orchestration только последовательность и безопасный local state, сложную проверку identity/schema и render переиспользовать из Go; удалённые проверки/установку держать в ограниченном installer/Ansible пути. Не дублировать SSH stack, credential handling и manifest. Имена новых файлов — планируемые, уточнить при реализации без повышения области. Допускается меньше файлов, если сохраняются контракты.

## Phased design and dependencies

1. **Baseline / подготовка**: согласовать интеграцию с чужими незавершёнными изменениями. Сборка и проверка committed release и inputs, immutable private scope, pin list, read-only discovery по физическому SSH. Владелец подтверждает весь парк, DB identity/schema, сохранённые static route pin/UUID, cloud linkage и фактические prerequisites. Подготовка не вызывает bootstrap, provider update, service stop или migration. Симулированный стенд можно готовить независимо.
2. **Окно обслуживания / прекращение автоматизации**: явное разрешение на immutable scope и подтверждение эксклюзивного обслуживания; host-by-host inventory источников активации (включая operators/CI, primary automation, managed/former nodes). Сначала остановить пускатели, затем workers/services, реально проверить пустые cgroups, queued jobs, effective units, detached и внешние исполнители; сохранить start barriers до передачи новой версии. На primary только доказанные Ultra automation writers, сохранить DB/SSH. Если невозможно доказать завершение внешних операций (provider/DNS/firewall), очистку не начинать; отдельное ручное согласование. Повторить read-only DB и topology observation после остановки. Не требуется читать legacy receipts как протокол; сохранить evidence, пока внешние ссылки нуждаются в нём.
3. **Очистка**: только текущие bridge/static и явные объекты из проверенной таблицы ниже. Перед каждой мутацией сверить host identity, удержание окна/локального lock, весь парк остановленных writers, protected path boundary и фактический объект. Host-local operation не следует ссылкам и не проходит mount; избежать check/use race в поддерживаемом доверенном окружении, не заявлять безопасность против независимого root. Unknown object -> stop. Изоляция/замена только разрешённых old objects, нового runtime не касаться. Свежий namespace installer и отсутствие legacy dispatch подтверждаются до установки; не удалять старые gates в действующем namespace ради доступа.
4. **Install/activate VPN**: использовать frozen manifest/inputs, существующие render/roles в выделенном path без старых checkpoint/receipts и без DB provisioning; не запускать роли broad bootstrap без аудита side effects. Проверить новый unit/spec/digest, сохранив старые start barriers до конкретной смены на новый unit; staged files и reload проверяются до enable/start. Сначала static exits, retained managed compatibility, затем bridge/ingress и bot. Подтвердить existing DB schema без migration до старта и на reconnect; сохранить tunnel/replica и verify streaming/replay. Не активировать provider/lifecycle writers автоматически до повторного согласования и проверки нового controller/operation linkage. Публикация Happ off. При каждом повторе различать old/new/partial; при неизвестном исходе stop, не общий rollback.
5. **Verify VPN**: по каждому маршруту доказанная передача данных без fallback, реальный public listener и тестовый пользователь, bot/Mini App и подписка с publication off; проверить отсутствие неожиданной DDL, DB identity и retained route/keys. Включить новую автоматизацию только тогда, когда старые writers не могут вернуться, pending operations согласованы, новая identity/controller и persisted linkage проверены. При необходимости оставить fleet paused до ручного решения, статус partial, не full success. Отсутствие внешней операции после provider request нельзя вывести из таймаута.
6. **Ping & завершение**: отдельное действие, при запрошенном флаге; update managed exit только узко, не recreate. Проверить server ping per exit и фактический Happ subscription/client. Если неудача, диагностировать реальную конфигурацию; при непроверенной публикации не завершать operation, сохранить VPN. Не менять политику canonical config на guessed value; после доказанной активации согласовать с фактической выкладкой, права 0600, сохранить previous snapshot private; завершить exclusive window только когда нет старых/новых неоднозначных действий. Доступный VPN с выключенной публикацией допускается как отдельный явно подтверждённый частичный результат.

### Candidate ownership boundary (not permission to delete)

| Class | Candidate source / objects | Decision |
|---|---|---|
| Disposable on current non-DB host | `runtime.db` + proven journal sidecars, obsolete app binary/spec/env (only after needed inputs preserved), old controller/deploy runtime and units | exact per-role leaf / verified isolated tree, only after no writers; distinguish generation; no arbitrary recursive cleanup |
| Requires extraction/retention review | `/var/lib/ultra-ansible`, `/opt/ultra-ansible`, `/opt/ultra-recovery`, `/var/lib/ultra-relay/vultr`, automation files, old operations, `exit_nodes.bootstrap.json`, local dist/manual snapshots | mixed ownership and status/keys; cannot declare entire root disposable; preserve necessary identities and evidence; no old executables in new runtime |
| Preserve | SSH config/keys/authorized access, system packages, DB primary/all its storage/config, DB tunnel identity and unit, standby PGDATA and service, subscription keyring, cert/key and route IDs/pins, fleet identity, managed cloud VM and DB rows, firewall/network outside exact approved object | protected even if name has Ultra prefix; observe and verify; no regeneration or deletion by default |
| Unknown or shared | nginx/certbot/cron, mount aliases, drop-ins, jobs of unclear ownership, other provider or root tasks | manual classification/coordination; not automatically stopped, overwritten, unmounted or removed |

Implementation task must derive exact allowlist from current and supported historical layouts, use no pattern-based deletion, check real paths, mount/bind/hardlink aliases and directory ancestry/ownership, refuse unknown mount or change. Separate app config rendering from preservation of secret-bearing inputs. Never expose them in plan/report.

### Failure and trust matrix

| Failure | Safe response |
|---|---|
| Before maintenance | no remote mutation; update frozen inputs and repeat inspection |
| During stop or barrier setup | remain in exclusive window; observe actual units/jobs/processes; complete only proven owned barriers; do not clean |
| Lost response after cleanup/isolation | inspect source and destination identity and installed generation; classify old/isolated/new/unknown, never remove new state |
| During install or enable | inspect candidate file/unit/effective state, reapply only convergent verified owned steps; unknown activation or external action -> stop |
| Provider action already sent | retain links/evidence; read provider state and DB, require terminal outcome/no pending effect; no blind retry even if no receipt |
| After VPN but before/during ping publication | verify actual policy and per-route data; do not rerun destructive phases; leave status partial/blocked until verified |
| Reboot/operator disconnect/changed scope | persistent barriers and private frozen scope; re-establish exclusive window and fresh observations; if impossible, stop; no old journal required |

### Baseline and work ownership

Do not overwrite current changed/untracked `production_replace_*`, `live_exit_ping*`, `internal/deployansible/{lifecycle,local,rebuild_fence,service}*`, DNS recovery scripts or docs. Record `git status` and base commit for implementation handoff; owner decides which changes are ready/reusable, coordinate collisions before edits. Reuse concepts/tests only after reviewing source and independently passing targeted checks; untracked files are not assumed to be delivered by committed candidate. No reset/stash/checkout/commit/push. Existing 009 spec/tasks intact; features may share branch. `009` remains reference, not an implementation dependency.

## Complexity Tracking

No constitution violations justified or requested. Simplicity here means one explicit operator-controlled window, local serialization and verifiable stages instead of distributed compatibility/lease choreography. It does not mean eliminating identity checks or assuming systemd knows all writers.

**Post-design Gate**: pass design against I–VI; actual testbed, provider state/inventory, operator exclusivity, release provenance/inputs, permission and baseline integration are outstanding execution gates. No unresolved product-scope clarification: ambiguous production facts fail closed. No production readiness asserted.
