# Research: Telegram Go Client

## Dependency status

В исходном состоянии этой спеки `go.mod` содержал `github.com/go-telegram-bot-api/telegram-bot-api/v5 v5.5.1`. На 2026-12-18 GitHub по-прежнему помечает v5.5.1 последним релизом, а официальный changelog Telegram указывает Bot API 10.5 от 22 ноября 2026 года. Это подтверждает значительное отставание SDK от текущего API, но само по себе не доказывает, что репозиторий архивирован или что используемые Ultra методы сломаны. [Релизы SDK](https://github.com/go-telegram-bot-api/telegram-bot-api/releases), [официальный changelog Bot API](https://core.telegram.org/bots/api-changelog).

Текущий результат: SDK удалён из `go.mod` и `go.sum`. `internal/bot/` использует узкие DTO и управляемый приложением HTTP-клиент; заменяющий SDK не добавлялся. Основание миграции — меньшая поверхность зависимостей и контроль polling/timeout/retry/error-redaction, а не утверждение о немедленной уязвимости.

## Decision

Пока не переходить на `github.com/go-telegram/bot`, несмотря на его актуальную поддержку Bot API 10.5 и свежие релизы. Аудит Ultra показал, что приложение уже использует свой `telegramJSON` для `getMe`, ручного `getUpdates`, большинства методов, а также queued sends. Старый SDK в основном даёт DTO, command parsing, `BotAPI.Client/Self` и несколько `NewMessage`/`Send` обёрток.

Новый SDK не заменит manual polling без смены поведения: у него асинхронный dispatch и иное управление offset/error logging; его default error path может включить тело ответа. Оба SDK не имеют значимого транзитивного dependency footprint по текущему коду, поэтому измеримого выигрыша runtime от замены SDK нет. Самый узкий путь — удалить устаревшую зависимость, сохранить manual polling и расширить внутренний HTTP client/DTO только под реально используемые методы. Если потребуется массовое использование новых Bot API методов, решение пересмотреть отдельной feature.

Проверяемые обязательства для миграции: shared update payloads `chat_shared`/`users_shared`; update offset, allowed types и sequential dispatch; custom SOCKS transport; лимиты ответа и безопасная форма errors; все фактические sendMessage/markup destinations; context cancellation; retry-after и terminal error mapping.

## Sources

- Current library release: https://github.com/go-telegram-bot-api/telegram-bot-api/releases/tag/v5.5.1
- Current repository activity: https://github.com/go-telegram-bot-api
- Telegram Bot API changelog: https://core.telegram.org/bots/api-changelog
- Candidate release: https://github.com/go-telegram/bot/releases/tag/v1.32.0
- Candidate README and API coverage: https://github.com/go-telegram/bot
- Telegram Go library list: https://core.telegram.org/bots/samples#go
