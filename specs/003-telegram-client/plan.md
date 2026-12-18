# Implementation Plan: Replace Telegram Go Client

**Branch**: `refactor/main-cleanup` | **Spec**: [spec.md](spec.md)

## Summary

Вынести очистку Telegram library в ограниченную задачу. Сохранить ручной polling и raw API transport, которыми Ultra уже пользуется; заменить только оставшиеся типы, error wrappers и send helpers на узкие application-owned DTO/client.

## Technical Context

Go; текущий bot расположен в `internal/bot/`. HTTP long polling и собственный HTTP endpoint для Telegram Mini App callbacks используются раздельно. Текущие retry/error semantics находятся в `internal/bot/reliability.go` и отправке оповещений. Новая библиотека должна позволять передать собственный `http.Client` и контекст shutdown без тяжёлого дополнительного runtime.

## Design

1. Создать карту import/type/method usages и characterization tests для обновлений, команд, callbacks, сообщений, keyboard/markup, alerts и error handling.
2. Описать ограниченные внутренние DTO и API error без полей ответа, которые могут содержать токены или private payloads.
3. Перенести все `BotAPI.Send` пути на уже используемый `telegramJSON` с typed request/response, ограничением response body, контекстом, таймаутами и безопасными ошибками.
4. Сохранить ручной polling: sequential dispatch, offset, allowed update types, 25-секундный long poll, 35-секундный deadline, backoff и shared-chat/user update fields.
5. Не менять автономную валидацию Mini App initData; удалить старую зависимость после проверок всех потоков.

## Constraints

- Новый Telegram SDK не добавлять в рамках этой фичи. Повторно оценить его отдельно, если проект начнёт использовать широкий набор новых Bot API методов.
- Никакие изменения инфраструктуры или production credentials не нужны.
- Результаты замеров и нагрузочные claims не переносить из других библиотек; цель — поддерживаемость и совместимость, не ускорение VPN dataplane.
