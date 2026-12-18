# Архитектурные решения

ADR фиксирует долгосрочный выбор границ компонентов, данных, доверия, внешних контрактов и эксплуатации. Текущее устройство описывает [архитектура](../architecture.md), процедуры — тематические инструкции.

## Правила отбора

- Решение должно быть полезно после завершения текущей задачи и иметь проверяемые источники.
- Не записывать результаты отдельных запусков, текущие IP и тарифы, временные обходы, пробные параметры, журналы расследований и неподтверждённые причины сбоев.
- Эксперимент становится основанием ADR только после принятия долгосрочного решения; его оперативные настройки остаются вне ADR.
- Сохранять известную аргументацию. Изменение решения оформлять новым ADR; неизвестные исторические мотивы не придумывать.

## Формат и жизненный цикл

Использовать [шаблон](template.md), имя `NNNN-short-title.md` и следующий свободный номер. Номера не переиспользуются. Разделы шаблона и дата `YYYY-MM-DD` обязательны.

- `proposed` — ещё не принято владельцем.
- `accepted` — согласовано; этот статус сам по себе не подтверждает завершение реализации.
- `superseded` — заменено: обязательна ссылка на новый ADR в разделе «Заменено».
- `deprecated` — не действует и замены нет; причина описана в последствиях.

Структуру и ссылки проверяет `make harness-check`; обоснованность и устойчивость содержания проверяет ревью.

## Индекс

| ADR | Статус |
| --- | --- |
| [0001 — Контекст Codex в репозитории](0001-codex-context.md) | accepted |
| [0002 — Failover по передаче полезных данных](0002-exit-failover.md) | accepted |
| [0003 — Отзываемая подписка Happ](0003-happ-subscription.md) | superseded |
| [0004 — Резерв по месту измеренного отказа](0004-reserve-topology.md) | superseded |
| [0005 — Закрытый допуск и восстановимая подписка](0005-member-access.md) | accepted |
| [0006 — Сохраняемые операции Vultr](0006-cloud-operations.md) | accepted |
| [0007 — Учётные данные локаций одного доступа](0007-location-profiles.md) | superseded |
| [0008 — Асинхронные копии БД и ручное восстановление](0008-database-recovery.md) | superseded |
| [0009 — Учёт выходов и адаптивные бюджеты трафика](0009-traffic-budgets.md) | superseded |
| [0010 — Месячные квоты и подтверждённое применение маршрутов](0010-monthly-quotas-and-route-application.md) | accepted |
| [0011. Отдельный HTTPS-вход подписок](0011-subscription-ingress.md) | superseded |
| [0012. HTTPS-вход на постоянном узле](0012-permanent-subscription-ingress.md) | accepted |
| [0013 — Failover только автоматического профиля](0013-auto-only-exit-failover.md) | superseded |
| [0014 — Подтверждённый тариф Vultr для обновления квот](0014-saved-vultr-plan-for-quotas.md) | superseded |
| [0016 — Публичный доступ только через VLESS](0016-public-vless-only.md) | accepted |
| [0017 — Постоянный HTTPS VPN и изолированный эксперимент](0017-xhttp-ingress.md) | superseded |
| [0018 — Автономный relay и предпочтительная страна](0018-autonomous-relay-and-preferred-country.md) | accepted |
| [0019 — Общая квота провайдера и личный потолок](0019-provider-pool-quotas.md) | accepted |
| [0020 — Общий исполнитель инфраструктуры Ansible](0020-ansible-infrastructure.md) | accepted |
| [0021 — PostgreSQL на отдельном сервере](0021-dedicated-database.md) | superseded |
| [0022 — Реплика PostgreSQL на bridge](0022-bridge-postgres-replica.md) | accepted |
| [0023 — Destructive production replacement preserving the database](0023-destructive-production-replacement.md) | accepted |
| [0024 — Единый XHTTP/TLS транспорт](0024-single-xhttp-tls-transport.md) | accepted |
