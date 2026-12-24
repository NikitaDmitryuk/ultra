# Implementation Plan: Ускорение конвейера выкладки

**Branch**: `007-deploy-pipeline-speedup` (фактическая Git-ветка `refactor/main-cleanup`) | **Date**: 2026-12-21 | **Spec**: [spec.md](spec.md)

## Summary

Ускорить штатную сборку и replacement без изменения trust boundaries: локальный preflight до затратной сборки, post-build validation до SSH, проверяемые кэши, измерения фаз, вычисление schema max и восстановление Happ через раздельные pre-fence identity и post-bootstrap attestation. Remote gates остаются обязательными. Целевые времена — критерии приёмки на выделенном стенде, не обещание.

## Technical Context

**Language/Version**: Go (версия в go.mod), Python 3, shell, Ansible.
**Dependencies**: существующие Go toolchain, OpenSSH, Ansible, pip, age; новые зависимости не предполагаются.
**Storage**: приватные файлы в `dist/cache/` и состоянии `dist/manual/`; PostgreSQL неизменна.
**Testing**: Python regression scripts, Go tests, Ansible lint и harness; изолированная topology VM для приёмки.
**Platform**: Linux operator и Linux bridge/exit, существующие amd64/arm64 ограничения.
**Type**: операторский build/replacement CLI.
**Goals**: cold ≤40 мин, warm ≤20 мин, локальные ошибки ≤2 мин — измерить, не предполагать.
**Constraints**: никакой production операции или install.config без отдельной авторизации; fail closed, pinned SSH, immutable evidence и отсутствие повторов мутаций с неоднозначным исходом.
**Scope**: `scripts/`, `Makefile`, `cmd/ultra-install/`, существующие тесты и тематические документы; без изменения схемы БД.

## Constitution Check

До исследования: PASS условно — горячий путь и публичный ingress не меняются; автономность relay, DB и права не ослабляются; новых зависимостей нет. Измерения до/после, независимые тесты историй, `make harness-check`, Go tests и ansible-lint обязательны для реализации. Проверка стенда и production — только при отдельном разрешении. После дизайна: PASS при соблюдении [contracts](contracts/pipeline.md); целевые сроки и воспроизводимость подлежат доказательству, не считаются выполненными. Любое ослабление gate или новая зависимость требует повторной оценки.

## Project Structure

```text
specs/007-deploy-pipeline-speedup/{spec,plan,research,data-model,quickstart,tasks}.md
specs/007-deploy-pipeline-speedup/contracts/pipeline.md
scripts/manual-deploy.py, scripts/build-ansible-bundle.py, scripts/build-release-manifest.sh
scripts/test-manual-deploy.py, scripts/test-release-assets.py
cmd/ultra-install/production_replace*.go и соответствующие тесты
internal/db/migrate.go, internal/db/migrations/
Makefile, docs/development.md, docs/production-replacement.md
```

Планировать изменения на основе фактического состояния файлов перед реализацией; спецификация и текущий dirty tree принадлежат пользователю. Документы вне feature обновлять только на этапе реализации и при наличии устойчивого подтверждённого поведения.

## Complexity Tracking

Нарушений конституции не предусмотрено. Устройство кэша и перестановка attestation требуют тестов границ доверия; не допускается трактовать свежий локально вычисленный hash как доверенное происхождение.
