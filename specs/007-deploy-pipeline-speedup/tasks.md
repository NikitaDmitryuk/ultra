# Tasks: Ускорение конвейера выкладки

**Input**: [plan](plan.md), [spec](spec.md), [research](research.md), [data model](data-model.md), [contract](contracts/pipeline.md). Не менять production и `install.config`; выделенный стенд только после отдельного разрешения. Незавершённые пользовательские изменения сохранять.

## Phase 1: Setup

- [X] T001 Сверить текущее состояние и существующие вызовы в `scripts/manual-deploy.py`, `scripts/build-ansible-bundle.py`, `cmd/ultra-install/production_replace.go` с планом и записать расхождения в `specs/007-deploy-pipeline-speedup/research.md` без изменения чужой работы.
- [ ] T002 Выбрать и зафиксировать независимый источник доверенного wheel lock и процесс обновления с платформами и транзитивными зависимостями в `specs/007-deploy-pipeline-speedup/research.md`; при отсутствии подтверждённого источника блокировать задачи wheel cache, не использовать TOFU.

## Phase 2: Foundational

- [X] T003 Добавить в `scripts/test-manual-deploy.py` фиктивный executor, подтверждающий отсутствие сетевых операций и production-мутаций во всех локальных сценариях.
- [X] T004 Зафиксировать в `specs/007-deploy-pipeline-speedup/quickstart.md` методику сравнения одинаковых commit, toolchain и build inputs для cold/warm, включая исходные хэши и ограничения стенда.

## Phase 3: US1 — Кэши и воспроизводимость (P1, MVP)

**Независимая проверка**: два одинаковых сборочных прогона, второй без загрузок; corruption и отсутствующий доверенный pin отклоняются; сравниваются все manifest hashes.

- [ ] T005 [P] [US1] Дополнить `scripts/test-release-assets.py` фикстурами cache hit/miss, повреждения, небезопасных прав и недоверенного lock, сравнить фактические cold/warm hashes.
- [ ] T006 [US1] Реализовать приватное атомарное хранение и повторную независимую hash-проверку age и wheels в `scripts/build-ansible-bundle.py` после T002 и T005; cache miss сообщает имя и инструкцию, hash после загрузки не является pin.
- [ ] T007 [US1] Настроить persistent Go cache с совместимостью toolchain в `scripts/manual-deploy.py` и `Makefile`, не разделяя доверие между разными владельцами.
- [ ] T008 [US1] Устранить найденный тестами недетерминизм архивов и manifest в `scripts/build-ansible-bundle.py` и `scripts/build-release-manifest.sh`; при невозможности не объявлять FR-003 выполненным.
- [ ] T009 [US1] Описать штатное доверенное заполнение cache и recovery повреждения в `docs/development.md` после подтверждения поведения тестами.

## Phase 4: US2 — Ранние ошибки (P1)

**Независимая проверка**: несколько независимых дефектов выводятся до сборки и SSH; после сборки испорченный bundle блокирует SSH; traceback приватен.

- [ ] T010 [P] [US2] Добавить в `scripts/test-manual-deploy.py` проверки lock, нескольких локальных ошибок, post-build повреждения, приватного файла 0600, его изоляции по запуску и отказа создания журнала.
- [ ] T011 [US2] Разделить read-only pre-build и обязательный post-build preflight в `scripts/manual-deploy.py`, сохранив все remote gates и защиту от гонок.
- [ ] T012 [US2] Реализовать приватный traceback и краткий безопасный код в `scripts/manual-deploy.py`, не раскрывая секреты в stdout/stderr.

## Phase 5: US5 — Recovery Happ (P1)

**Независимая проверка**: fake executor с отсутствующим старым controller и подтверждёнными identity проходит один bootstrap и проверяет static/cloud ping; отсутствие identity блокирует fencing, неверный candidate controller блокирует stage.

- [ ] T013 [P] [US5] Добавить регрессии отсутствующего controller, missing/ambiguous pins, несовпадения binding и архитектуры в `cmd/ultra-install/production_replace_exit_ping_test.go` и `cmd/ultra-install/production_replace_test.go`.
- [ ] T014 [P] [US5] Добавить проверки подмены installer, отказа attestation, lease/drain, rollback и неопределённой мутации в `cmd/ultra-install/production_replace_exit_ping_integration_test.go`.
- [ ] T015 [US5] Разделить pre-fence snapshot достоверных identity/pins/архитектуры и post-bootstrap controller attestation в `cmd/ultra-install/production_replace_exit_ping.go` и `cmd/ultra-install/production_replace_exit_ping_installer.go`; при недоступности данных остановиться до fencing.
- [ ] T016 [US5] Встроить проверку фактического candidate controller до lease/stage/publish и повторную проверку bindings под lease/drain в `cmd/ultra-install/production_replace.go` и `cmd/ultra-install/production_replace_exit_ping.go`, сохранив все reservation, primary, quiescence и cleanup gates.
- [ ] T017 [US5] Отдельно отображать VPN и per-exit Happ readiness в `cmd/ultra-install/production_replace_exit_ping.go`, не объявляя публикацию готовой при непроверенном exit.
- [ ] T018 [US5] После подтверждения обновить действующий порядок и recovery-ограничения в `docs/production-replacement.md`; не обещать recovery при неизвестной identity.

## Phase 6: US3 — Schema max (P2)

**Независимая проверка**: новая зарегистрированная миграция автоматически меняет manifest; пустой, дублированный или несовпадающий runtime-набор отвергается.

- [ ] T019 [P] [US3] Добавить в `scripts/test-release-assets.py` фикстуры корректной новой миграции и несовпадения файлов, embed и регистрации в `internal/db/migrate.go`.
- [ ] T020 [US3] Вычислять schema max из проверенного набора и fail closed при несогласованности в `scripts/build-release-manifest.sh` с учётом `internal/db/migrate.go`.

## Phase 7: US4 — SSH и измерения (P3)

**Независимая проверка**: локальные фикстуры показывают длительности фаз и узлов и не повторяют мутацию с неопределённым исходом; реальное ускорение требует отдельного стенда.

- [ ] T021 [P] [US4] Добавить тесты безопасных phase timings и SSH-ошибок без повторного выполнения мутации в `scripts/test-manual-deploy.py` и `cmd/ultra-install/production_replace_ssh_test.go`.
- [ ] T022 [US4] Измерять безопасные длительности build/preflight/SSH per node в `scripts/manual-deploy.py` и `cmd/ultra-install/production_replace_ssh.go`, без raw сообщений и секретов.
- [ ] T023 [US4] Измерить источник задержки на разрешённом изолированном стенде и зафиксировать вывод в `specs/007-deploy-pipeline-speedup/research.md`; оставить `ControlMaster=no`, пока безопасность и выигрыш изменения не доказаны.

## Phase 8: Проверка и завершение

- [ ] T024 Запустить локальные тесты из `specs/007-deploy-pipeline-speedup/quickstart.md`, `make harness-check`, Go tests и ansible-lint; отметить отсутствующую DB-интеграцию и недоступные проверки.
- [ ] T025 Проверить cold/warm hashes и все сценарии `specs/007-deploy-pipeline-speedup/contracts/pipeline.md`; записать наблюдения, не объявляя неподтверждённую воспроизводимость успешной.
- [ ] T026 Только после разрешения провести отдельную стендовую приёмку recovery и baseline/candidate timing по `specs/007-deploy-pipeline-speedup/quickstart.md`; без стенда оставить performance и end-to-end acceptance открытыми.
- [ ] T027 Проверить diff и обновить только подтверждённое устойчивое поведение в `docs/development.md` и `docs/production-replacement.md`.

## Зависимости и порядок

T001–T004 → истории; T002 блокирует T006. Тесты соответствующей истории до реализации. US1 и US2 могут независимо проверяться после foundation; US5 не зависит от cache; US3 и US4 независимы при синхронизации изменений общих файлов. Для полной проверки preflight schema US2 интегрируется с US3. T023 выполняется после timing T022, T024–T027 после соответствующих историй. Одновременное редактирование одного файла не допускается.

## Примеры независимой работы

- US1: тесты `scripts/test-release-assets.py` независимо от подготовки доверенного wheel lock.
- US2: разработка тестов `scripts/test-manual-deploy.py` независимо от schema tests в `scripts/test-release-assets.py`.
- US5: тесты capture в `production_replace_exit_ping_test.go` и транзакций в `production_replace_exit_ping_integration_test.go` независимы.
- US3: фикстуры `scripts/test-release-assets.py` независимо от тестов SSH в `production_replace_ssh_test.go`.
- US4: тесты SSH в Go независимо от тестовых артефактов сборки; общий `scripts/test-manual-deploy.py` редактировать последовательно.

## Стратегия

MVP — US1 при разрешённом wheel lock, с отдельной проверкой безопасности и воспроизводимости. Затем US2 и US5 как P1, US3, US4 последней. Без подтверждённого lock не подменять его самодельным: продвигать независимые истории. Ни локальные тесты, ни документация не разрешают production deploy.
