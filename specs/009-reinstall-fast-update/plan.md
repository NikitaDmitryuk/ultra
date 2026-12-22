# Implementation Plan: Полная переустановка и быстрые обновления

**Branch**: `refactor/main-cleanup` | **Date**: 2026-12-22 | **Spec**: [spec.md](spec.md)

## Summary

Разделить разрушительную замену non-DB окружения и обновление новой установки. Первая не зависит от старого локального состояния, вторая сохраняет учёт и измеряет простой. PostgreSQL защищена в обоих сценариях.

## Technical Context

**Language/Version**: Go по go.mod, Python 3, Ansible.\
**Primary Dependencies**: systemd, Xray, PostgreSQL, существующий installer.\
**Storage**: существующая PostgreSQL; локальный runtime journal новой установки.\
**Testing**: Go, Python, Ansible; выделенные тестовые PostgreSQL и systemd только по отдельному разрешению.\
**Target Platform**: Linux VPS.\
**Project Type**: relay и CLI-развёртывание.\
**Performance Goals**: измерить время недоступности VPN до выбора порога; фиктивный порог не назначается.\
**Constraints**: не изменять VPS или production без отдельного разрешения; существующая БД остаётся на месте; активные функции сохраняются.\
**Scale/Scope**: bridge и exits; Gaming отдельно, 1-vCPU bridge без Gaming.

## Constitution Check

До и после проектирования: новых зависимостей и изменений топологии нет; горячий путь не оптимизировать без базлайна; испытания БД только на выделенной БД; фактические systemd и performance результаты обязательны перед приёмкой. Конституционные проверки не заменяются моками. Открытые внешние испытания являются блокером готовности, не разрешением выполнить операции.

## Project Structure

```text
cmd/ultra-install/                 replacement и orchestration
cmd/ultra-relay/ internal/proxy/   lifecycle и учёт
internal/db/                       сохранение DB-совместимости
deploy/manual-update/              последующие обновления
deploy/ansible/                    новая установка
scripts/                           локальные регрессии
docs/                              действующие контракты
```

## Complexity Tracking

Нарушения конституции не предусмотрены. Точное архитектурное решение быстрого переключения выбирается после исследования и проверки жизненного цикла; оно не утверждается заранее.
