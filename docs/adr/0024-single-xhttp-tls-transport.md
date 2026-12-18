# 0024 — Единый XHTTP/TLS транспорт

## Статус

accepted

## Дата

2026-12-17

## Контекст

Поддержка нескольких входных security/transport профилей и туннельного gRPC
усложняет спецификации и установку. Пользовательский Xray wire config и выбор
транспорта не нужны: product schema хранит endpoint identity, а renderer
формирует bridge→exit XHTTP/SplitHTTP `stream-up` поверх TLS с ALPN h2.
Happ renderer допускает TLS endpoint XHTTP.

## Решение

Единственный клиентский профиль — VLESS/XHTTP/TLS. Единственный транспорт
bridge→exit — VLESS/XHTTP/SplitHTTP `stream-up` с TLS и ALPN `h2`, выбранный
в renderer, без config selector. HTTP Host, path, TLS server name и сертификат
остаются endpoint identity; mode, fingerprint, ALPN, XMUX, padding, fragment
и сырой Xray JSON не являются пользовательскими настройками. Pinned Xray JSON использует
`network: splithttp` как внутренний network enum, а не как выбор оператора.
Reality public/client profiles, gRPC, `xray_wire`, transport selectors,
`mimic_preset` и aliases `apijson`, `plusgaming`, `steamlike` retired/rejected;
старые примеры не являются входом для текущего decoder или установщика.

## Рассмотренные альтернативы

- Сохранить публичный Reality как резервный клиентский профиль: отклонено,
  поскольку текущий публичный контракт ограничен XHTTP/TLS.
- Сохранить gRPC для bridge→exit: отклонено; renderer выдаёт только утверждённый
  XHTTP/SplitHTTP профиль без выбора транспорта в config.
- Сохранить preset и aliases для нормализации старых значений: отклонено,
  поскольку строгий decoder отвергает эти поля, а renderer использует явные
  Host/SNI параметры.

## Последствия

Спецификации, примеры и профили клиента имеют один сгенерированный транспортный
контракт; старые пользовательские Xray поля требуют явного удаления при миграции
и не должны молча нормализоваться. Перед production-публикацией должны пройти Linux и Android
Happ acceptance: обновление подписки, соединение по мобильной сети и Wi-Fi,
передача TCP/UDP полезного трафика, проверка SNI/Host/certificate и восстановление
после перезапуска relay. Если gate не пройден, изменение не публиковать, а
установленный рабочий профиль сохранить до отдельного решения о миграции.

## Источники

- [Strict spec decoder](../../internal/config/spec.go)
- [Xray tunnel renderer](../../internal/config/xray_helpers.go)
- [Happ renderer](../../internal/config/happ.go)
- [Инструкция TLS](../../deploy/TLS.md)
