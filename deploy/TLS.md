# TLS между узлами bridge и exit (XHTTP)

Сегмент **bridge** → **exit** использует VLESS/XHTTP/TLS. Для новой установки
задайте `MAIN_EXIT_DOMAIN=tunnel.example.com`: DNS A этого имени указывает на
`MAIN_EXIT_IP`, bridge подключается к явному IP exit, передавая это имя в TLS SNI
и HTTP Host. Используется проверка публичного CA и имени, без `allowInsecure`
и без pin leaf-сертификата. Клиентский ingress использует XHTTP/TLS.

Канонический `install.config` не содержит отдельного блока Xray connection
settings. Транспорт, режим, ALPN, TLS fingerprint и XMUX фиксирует renderer;
оператор задаёт только инфраструктуру и необходимые endpoint identity. В
управляемом режиме не добавляются придуманные Steam/API заголовки.

## Управляемый сертификат отдельного exit

Первый поддержанный сценарий — чистый schema 2 bootstrap с одним exit,
`REUSE_BRIDGE_SPEC=false`, прямым ingress и управляемым Vultr DNS. Имя exit
должно быть отдельной меткой `DNS_ZONE`, отличной от имён bridge и бота.
Перед настройкой exit Ansible на bridge создаёт принадлежащую ему A-запись
с ролью `tunnel`; DNS credentials остаются на bridge.

На exit Ansible устанавливает nginx/certbot, открывает TCP/80 в уже включённом
UFW, выпускает отдельный HTTP-01 сертификат и настраивает `certbot.timer`.
`TUNNEL_PORT=80` отклоняется: этот порт занят nginx для HTTP-01.
В компонентном bootstrap DNS применяется в `bootstrap-postgres` до
`bootstrap-exit`; последний выдаёт подтверждение CA/hostname без leaf pin.
`bootstrap-bridge` и проверка возобновления используют этот режим из frozen
inventory; сравнение pin сохраняется только для прежних режимов аутентификации.
Внешний firewall провайдера должен пропускать TCP/80; автоматического изменения
такого firewall этот сценарий не выполняет. У домена не должно быть посторонней
AAAA-записи, направляющей ACME на другой сервер. Ошибка DNS/ACME прерывает
установку до активации relay; самоподписанного fallback нет.

Certbot hook проверяет цепочку CA, имя, срок и соответствие ключа сертификату,
затем копирует только локальную пару в `/etc/ultra-relay` с правами 0600 и
перезапускает relay после продления. Приватный ключ между серверами не передаётся.
Клиенты проверяют CA/hostname, поэтому продление не требует распространения pin.

Автоматический повтор неудачного deploy-hook в этой версии не предусмотрен:
после ошибки `nginx -t`, reload или restart необходимо проверить фактически
применённую пару и состояние обоих сервисов, а не полагаться на успешную выдачу
ACME. Если relay должен работать, но неактивен после ошибки, требуется явное
восстановление оператором.

Экспериментальные `ultra-tunnel-tls-reconcile.service` и `.timer` не входят
в поставку. Перед bootstrap или применением managed TLS fence проверяется
отсутствие этих units (включая загруженные), неизвестного hook, процессов
reconciliation и остатков `pending`, `.candidate-*`, `.retired-*` в
`/var/lib/ultra-tunnel-tls`. Ручное обновление exit также проверяет эти признаки
до подготовки и перед переключением. Обнаруженное состояние не удаляется и не принимается
за штатное. Перед выкладкой на ранее использованный exit оператор должен
подтвердить отсутствие экспериментальной версии; при наличии признаков не
запускать bootstrap или обновление. В отдельном согласованном обслуживании
проверить `systemctl list-units --all` и `systemctl list-unit-files` для обоих
units, активность certbot, точные байты hook, состояние каталога и соответствие
канонической пары текущей live-генерации, а также состояние nginx и relay.
Не удалять pending, не менять hook и не снимать marker `blocked` до выяснения
исхода транзакции. Проверка предполагает отсутствие параллельной установки
другой версии или ручного изменения TLS; неизвестный хост не считается чистым.

## Обновление существующей установки

Команды `upgrade` и её прежнего автоматического ACME upgrade/rollback больше нет.
Для обновления компонентов используйте [ручное обновление](../docs/manual-update.md)
с учётом его ограничений: активация и откат bridge сейчас закрыты fail-closed.
Оно не подтверждает прежний контракт сохранения managed ACME при upgrade.
Bootstrap не является способом обновления действующей установки или обходом
неподтверждённого host-local состояния сертификата.

Ниже описаны низкоуровневые форматы ранее созданных specs; они не выбираются
параметром `PRESET` в канонической конфигурации.

## Поле `tunnel_tls_provision`

В spec можно задать `tunnel_tls_provision`, чтобы зафиксировать способ получения сертификата на back-узле (удобно для эксплуатации и аудита конфигурации):

| Значение | Смысл |
|----------|--------|
| `acme_letsencrypt` | Публичный сертификат (часто Let’s Encrypt) на **домен**, совпадающий с ожидаемым SNI/host в канале. |
| `user_provided` | Файлы `fullchain.pem` / `privkey.pem` подготовлены вручную (коммерческий CA, свой PKI и т.д.). |
| `self_signed` | Самоподписанный сертификат (например `openssl` или канонический bootstrap с `GENERATE_EXIT_TLS=true`). Проще в развёртывании; цепочка доверия не совпадает с публичным CDN — учитывайте при планировании окружения. |

Пустое значение допускается для старых конфигов.

## Согласование SNI, сертификата и Host

- Renderer задаёт фиксированные Xray transport options; generated role spec
  сохраняет только endpoint Host/SNI/path/certificate identity. Поле
  `splithttp` в Xray JSON — внутренний network enum pinned core, не пользовательский
  selector. `mimic_preset` удалён и decoder его отклоняет.
- Сторона front проверяет сертификат сервера в соответствии с `splithttp_tls.server_name`.
- **Рекомендация:** имя в сертификате back (SAN/CN) и `splithttp_tls.server_name` должны быть согласованы: либо **свой домен** на back с валидным публичным сертификатом, либо режим `self_signed` с пониманием ограничений.

## ACME и только IP

Let’s Encrypt **как правило не выдаёт** сертификаты на «голый» IP без отдельного сценария. Практичный путь — **домен**, указывающий на back, и HTTP-01 или DNS-01 challenge (настройка вне `ultra-relay`).

## Пример self-signed на back

CN/SNI должны совпасть с тем, что ожидает front (обычно это `Host()` пресета):

```bash
openssl req -x509 -newkey rsa:2048 \
  -keyout /etc/ultra-relay/privkey.pem \
  -out /etc/ultra-relay/fullchain.pem \
  -days 3650 -nodes -subj "/CN=tunnel.example.invalid" \
  -addext "subjectAltName=DNS:tunnel.example.invalid"
```

Нужен **SAN** (не только CN): иначе при проверке имени хоста Go 1.23+ выдаёт `certificate relies on legacy Common Name field, use SANs instead`.

При `tunnel_tls_provision: self_signed` bridge→exit outbound использует **`pinnedPeerCertSha256`** (SHA-256 leaf-сертификата exit) вместо удалённого в Xray 26 `allowInsecure`. Pin записывается в `exit_nodes.bootstrap.json` / PostgreSQL при `make deploy`.

В `spec` для роли `exit` укажите `exit_cert.cert_file` / `key_file` на эти пути и при необходимости `tunnel_tls_provision`: `self_signed`.

## Несколько exit VPS

Каждая exit-нода — отдельный VPS со своим `spec.json` и **своим** `exit.tunnel_uuid` (регистрация на bridge через Admin API / Mini App). TLS-сертификат (`exit_cert`) выпускается **на каждом** exit-хосте при bootstrap или управляемой установке cloud exit. SAN/CN сертификата должны соответствовать `splithttp_host` / `splithttp_tls.server_name`, общим для всех exit в паре с bridge. Bridge хранит dial-адреса и UUID в PostgreSQL (`exit_nodes`), не в `spec.exit`.

## Публичный XHTTP/TLS

Основной HTTPS-вход обслуживает Nginx; продление сертификата выполняет graceful reload без перезапуска relay. Отдельный эксперимент загружает сертификат при старте и имеет собственный deploy-hook. Воспроизводимые команды и сохранение прежнего HTTP-01 бота — в [инструкции входа](../docs/xhttp-ingress.md).

## Отдельное имя сертификата backend бота

Имя TLS listener бота (`BOT_DOMAIN`) может отличаться от публичных
`SUBSCRIPTION_DOMAIN` и `VPN_DOMAIN`. Для существующего управляемого ingress
используйте узкую операцию `ultra-install backend-domain`: она получает webroot
сертификат, согласованно меняет окружение бота и `proxy_ssl_name` Nginx и добавляет
renewal hook с перезапуском только бота при продлении нового backend-сертификата.
Прежние публичные сертификаты и vhost сохраняются. После проверки применяется
отдельный `--action accept`, который обновляет канонический `BOT_DOMAIN`.
Условия владения, команды и откат — в [инструкции подписок](../docs/subscription-ingress.md#смена-имени-tls-backend-бота).
