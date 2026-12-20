# Полная замена production

`make deploy` — единственный штатный путь по умолчанию для полной замены
non-DB production. Он разворачивает выбранный committed candidate на bridge и
exit как новую установку; допускается полный простой и потеря состояния этих
узлов. Отдельный upgrade/adoption, продолжение старой выкладки и её rollback
не являются поддерживаемыми режимами.

Старые deployment journals, admission markers, worker jobs, receipts и прочее
состояние старой выкладки отбрасываются вместе со старым non-DB окружением. Они
не возобновляются, не откатываются и не согласуются с новой установкой. Старый
journal не блокирует новую замену. Неиспользуемые legacy runbooks и команды не
являются путём развёртывания.

## Независимый маршрут оператора

Для физической привязки SSH самого replacement и всех Ansible bootstrap-вызовов
задайте в каноническом `install.config` `ULTRA_MANUAL_UPDATE_SSH_INTERFACE`
(например, `eth0`) и при необходимости `ULTRA_MANUAL_UPDATE_SSH_SOURCE`
(буквальный локальный IPv4/IPv6). Названия ключей сохранены для совместимости с
ручным обновлением. Release-проверка аутентифицирует `ssh-direct-socket.py`;
OpenSSH запускает его как `ProxyCommand`, и socket привязывается к интерфейсу
через `SO_BINDTODEVICE`. Неверный helper, имя интерфейса или небуквальный адрес
останавливают запуск; fallback на обычный маршрут отсутствует. Привязка
действует для прямых операторских SSH к bridge/exit/primary и для первого
перехода через bridge при проверке primary. На удалённых узлах этот локальный
маршрут не устанавливается. Ansible повторяет SSH connection errors с кодом 255
до трёх раз; ошибки выполнения удалённой команды этим параметром не повторяются.

До запуска проверьте маршрут с машины оператора до bridge, primary и каждого
exit из текущей и предыдущих конфигураций:

```sh
ip -4 route get "$BRIDGE_IP"
ip -4 route get "$MAIN_EXIT_IP"
ip -4 route get "$DATABASE_IP"
```

Если команды показывают `dev happ-xray` и Happ подключён через обновляемый Ultra,
SSH управления зависит от сервиса, который replacement отключает. Симптомы
включают установленный TCP без SSH-баннера и внезапные таймауты primary через
bridge. Сохранение primary проверяется через bridge, а Ansible во время bootstrap
подключается к primary напрямую. Поэтому проверьте оба пути.

На Linux с NetworkManager можно добавить временные маршруты только для
адресов управляемых узлов. Возьмите физический интерфейс и его IPv4-шлюз из
`ip -4 route show default table main`. После добавления повторите `ip route get`
и убедитесь, что все адреса идут через выбранный интерфейс. Сохраняйте маршруты
до завершения replacement, включая проверку состояния приложений.

```sh
ROUTES="$BRIDGE_IP/32 $OPERATOR_GATEWAY, $MAIN_EXIT_IP/32 $OPERATOR_GATEWAY, $DATABASE_IP/32 $OPERATOR_GATEWAY"
nmcli device modify "$OPERATOR_UPLINK" +ipv4.routes "$ROUTES"
```

Добавьте в `ROUTES` остальные exit из инвентаря, если они есть. Сохраняйте
точный список добавленных маршрутов и избегайте дублей с уже настроенными
исключениями. После завершения удалите добавленные записи, оставив остальной
трафик Happ в прежней конфигурации.

```sh
nmcli device modify "$OPERATOR_UPLINK" -ipv4.routes "$ROUTES"
```

Проверенные SSH host keys по-прежнему обязательны.
Bootstrap отключает system-wide known hosts: доверие идёт только из pinned
`UserKnownHostsFile`. OpenSSH `ConnectionAttempts=3` повторяет TCP connect до
запуска удалённой команды; он не повторяет Ansible task и не покрывает сбой SSH
banner/key exchange после установки TCP.
[Руководство NetworkManager](https://networkmanager.pages.freedesktop.org/NetworkManager/NetworkManager/nmcli.html).

## Граница базы данных

PostgreSQL primary, прикладные таблицы, данные и версия миграций сохраняются.
Обычная замена не создаёт дамп, не восстанавливает, не импортирует и не мигрирует
прикладную базу. Для replica status bootstrap может восстановить только служебные
каталожные объекты `ultra_monitor` (схему, функцию и grants). Для отсутствующей
standby на новом bridge разрешено пересоздать только неактивный потерянный
physical slot `ultra_bridge` после проверки identity primary и replication login;
пользовательские роли и пароли не меняются. DB host не входит
в набор заменяемых узлов. На bridge cleanup также сохраняет DB tunnel, standby
data directory и `ultra-postgres-replica.service`, чтобы физическая реплика
продолжала работать. Если standby отсутствует, bootstrap создаёт её через
`pg_basebackup` по каноническому управляемому пути. Существующий PGDATA не
перезаписывается; потерянный slot при существующем PGDATA, активный slot при
отсутствующем PGDATA, отсутствующий slot или replication role останавливают
замену. После запуска обязательны streaming и replay свежего WAL marker.
`make deploy` проверяет узлы из текущей конфигурации,
последней успешно выложенной конфигурации и всех конфигураций неуспешных попыток
после неё: бывшие bridge/exit тоже очищаются, даже если их уже убрали из списка.
Последняя успешная конфигурация сохраняется как
`dist/manual/last-deployed.config`, а неуспешные снимки — в закрытом каталоге
`dist/manual/replacement-attempts/`. Снимок сохраняется до запуска первого
fencing-шага и остаётся до успешной замены, чтобы следующая попытка учла каждый
парк, на котором могла частично начаться предыдущая. Ошибка read-only admission
до fencing не оставляет снимок и не блокирует исправленную конфигурацию.
Предыдущие конфиги читаются только как lifecycle-инвентарь: удалённые настройки
транспортов и автоматического обновления игнорируются, но устаревшие ключи
топологии и секреты по-прежнему блокируют замену. Активный bootstrap-конфиг
отклоняет удалённые поля транспорта.
При успехе последняя успешная конфигурация обновляется, а снимки попыток удаляются.
Эти файлы служат только инвентарём целей; старые операции по ним не возобновляются.
Вывод исполнителя каждой замены сохраняется в закрытом файле `0600` в
`dist/manual/replacement-output/` с именем соответствующего workspace. При ошибке
сопоставляйте его с `stage.json`; вывод может содержать частные данные.
При первом запуске, когда таких снимков ещё нет, единственный известный список
целей — текущая конфигурация. Если до первого запуска из неё уже удалили старые
узлы, перед заменой сохраните прежнюю конфигурацию как
`dist/manual/last-deployed.config` с правами 0600. Команда
фиксирует identity и schema primary до замены и сравнивает их после неё. Если
кандидату нужна новая прикладная схема,
это отдельная явно спланированная операция, а
не часть обычной замены.

Обычный `make deploy` не требует предоставленного оператором backup, backup
digest, restore receipt или дополнительного ACK.

До первого remote fencing installer read-only проверяет фиксированный локальный
execution namespace. Повреждённый fence, running или отсутствующий receipt,
неизвестная операция и активный локальный исполнитель останавливают замену до
отключения сервисов. Точная failed generation прежней канонической replacement
может быть автоматически оставлена как evidence: её неизменяемый request должен
описывать только текущие и явно сохранённые предыдущие цели с pinned root transport,
а `primary-before.json` именно её workspace — ту же identity primary.
При закрытии подтверждённой failed generation сгенерированный Python-кэш рядом
с исходниками может остаться в архиве. Пропускаются только обычные файлы
`__pycache__/*.cpython-*.pyc` с соответствующим исходником и безопасными правами.
Хеш исходного комплекта и все остальные проверки retirement обязательны.
Проверка допуска к исполнению по-прежнему учитывает весь комплект.

Перед остановкой приложений replacement проверяет SSH primary и всего non-DB парка:
глобальный pre-authentication deadline `LoginGraceTime 30` и root SSH liveness: `ClientAliveInterval 10`, `ClientAliveCountMax 2`.
Глобальный owned prefix добавляется перед существующими Include, а root-only Include —
в конец `sshd_config`. Проверки `sshd -t` и `sshd -T -C` допускают только
переход LoginGraceTime с 120 на 30 секунд для всех пользователей и указанные
root liveness значения; остальные effective root/non-root настройки не меняются. Конфликт, чужой файл, неизвестный suffix после
managed Include или ошибка reload останавливают работу до app fencing; изменение
обоих файлов откатывается. До записи проверяются `ssh.service` MainPID/ExecStart,
реальный executable и startup args listener: поддерживается штатный
`/usr/sbin/sshd -D` с optional `-e`; custom `-f`/`-o`, неизвестные overrides и
заменённый executable закрывают gate. Проверенный listener получает SIGHUP через
pidfd, независимо от ExecReload unit. Активация обязательна и при идентичных
управляемых файлах: предыдущий процесс мог завершиться до reload.
Primary получает ту же SSH policy отдельно и никогда не включается в destructive inventory.
LoginGraceTime ограничивает время аутентификации всех пользователей; это не idle timeout
для уже аутентифицированных клиентов. Receipt version 2 связывает policy с ролью хоста.

Все операции с SSH-службой primary и проверки базы идут через bridge с
проверкой ключей обоих хостов.

До первого app fencing выполняется SSH-only census всего non-DB парка и primary;
эта ранняя проверка допускает работающие app workers и транзакции VPN.
После fencing повторяются свежие проверки sessions и primary transactions.
Обнаруженный blocker таким образом останавливает замену до отключения приложений;
новый сеанс после ранней проверки всё равно закрывает последующий gate.

Census распознаёт pre-authentication OpenSSH 10 только как проверенное дерево:
`sshd-session: [accepted]` под штатным listener и известные потомки `sshd-auth`
в состояниях `[session-auth]` / `[session-auth early]`. Проверяются точные
установленные executable, root ownership без group/world write, service cgroup
и отсутствие PAM/login scope. Неизвестный executable или потомок закрывает gate.
UID auth-процесса может быть ещё root до privilege drop; сам по себе UID не
доказывает успешную authentication. Именованный monitor `root [priv]` может
сохраняться после authentication и не является preauth-исключением.
Состояния соответствуют [OpenSSH 10 sshd-session](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/sshd-session.c#L1120)
и [sshd-auth](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/sshd-auth.c#L704);
неизвестный layout остаётся блокирующим.

Census не исключает и не завершает чужие SSH/PAM sessions. Он повторяет полную
проверку до 40 секунд и отслеживает все наблюдавшиеся SSH-деревья процессов, SID и PAM scope
после смены UID или reparenting. Timeout и неизвестные helpers оставляют gate закрытым.
Server-side liveness ограничивает жизнь новых неотвечающих SSH clients даже когда
TCP proxy удерживает backend-соединение; уже открытые до policy сеансы не получают
новую настройку. Responsive sessions и отделившиеся workers по-прежнему блокируют
замену. Первый rollout не может считать старые unknown sessions безопасными.

Перед fencing проверяется локальная quiescence. Затем под глобальным admission
lock штатная замена обнаруживает и останавливает весь non-DB парк, проверяет
remote sessions, workers и primary transactions, повторяет identity/schema/routes
primary и локальную quiescence. Только после этих проверок existing abandonment
protocol сохраняет failed receipt/dispatch и закрывает точную generation. Cleanup
и новый bootstrap выполняются после retirement; старый workspace не возобновляется.
Ошибка любой проверки сохраняет fence и запрещает cleanup/bootstrap.
От первой мутации до завершения bootstrap фиксированный account-global reservation
исключает любой другой поддерживаемый mutating dispatch, включая промежуток после
retirement. Дочерний bootstrap получает тот же locked descriptor с проверкой private
record, PID/start родителя и точного workspace; переменные окружения сами по себе
доступа не дают. Native SSH выполняется под локальным supervisor, который удерживает
lock и собственный ограниченный deadline при смерти родителя.

После успешного завершения reservation удаляется. Ошибка после начала remote
изменений сохраняет private marker и immutable scope. Следующий канонический запуск
может автоматически принять только запись умершего владельца с завершёнными
локальными исполнителями, теми же сохранёнными целями и identity primary; он заново
проводит полный remote fencing и quiescence перед cleanup. Живой исполнитель,
неизвестная область или повреждённая запись продолжают блокировать запуск.
Без fence порядок обычной замены сохраняется под тем же reservation. Локальный execution namespace не является
простым disposable каталогом bridge: его нельзя очищать вместо этих проверок.

Backup и restore PostgreSQL остаются отдельными явными инструментами для
аварийного восстановления или специально порученной операции с данными. Они не
являются предварительным условием `make deploy` и не должны применяться поверх
здоровой primary. См. [резервное копирование и восстановление](../deploy/recovery/README.md)
и [контракт отдельной БД](replication.md).

## Вспомогательная автоматизация и функциональность сервиса

Recovery preparation, backup readiness и automation recovery не блокируют
штатную VPN-замену. Bootstrap всё равно устанавливает controller, fleet identity
и Vultr provider integration, чтобы пользовательские операции создания,
проверки, замены и удаления cloud nodes оставались доступны. Замена сохраняет
и запускает Telegram-бота и Mini App.

## Публикация проверки задержки Happ

При `HAPP_EXIT_PING_ENABLE=true` replacement отдельно подготавливает сохранённые
DB-managed cloud exit: обычный список `p.Exits` содержит только статические узлы
и сам по себе не обновляет ранее созданные Vultr-серверы. Динамические узлы не
добавляются в destructive inventory и не пересоздаются.

Включение публикации требует явного `HAPP_PROVIDER_ID` и включённого серверного
флага. Если на bridge публикация уже включена, отсутствие явного
`HAPP_EXIT_PING_ENABLE` останавливает replacement до fencing: нужно явно выбрать
сохранение публикации или её отключение. Это более строгая граница полной замены,
чем обычный reuse spec. Явное `false` не запускает обновление сохранённых узлов.

До fencing фиксируются привязки cloud operation → exit и проверенные SSH host
keys: каталог операций на bridge удаляется при cleanup. При отсутствии pin
операции допустима только уже существующая запись для точного адреса из
канонического `known_hosts`; TOFU не применяется. Отсутствующая или неоднозначная
identity останавливает замену до отключения приложений.

Вспомогательные команды lease, готовности и проб используют установщик из
неизменяемого каталога версии контроллера. Его ожидаемые путь и SHA-256
привязаны к release manifest; после bootstrap они проверяются до staging.
Системный путь `/usr/local/bin/ultra-install` не является контрактом bootstrap.
До fencing отдельно проверяется размещение уже работающего контроллера. Если предыдущая
попытка уже замаскировала controller, повтор с публикацией `true` остановится на
этой проверке. `make deploy RECOVER_VPN_WITHOUT_HAPP_PING=1` сохраняет копию
канонического конфига с правами `0600` в `dist/manual/` и явно задаёт
`HAPP_EXIT_PING_ENABLE=false` и `EXIT_PING_ENABLE=false` перед штатной заменой.
Проверки reservation, primary и quiescence выполняются в обычном порядке. Это отключение
публикации не снимает masks и не возобновляет старый workspace; units восстанавливает
полная штатная замена. После проверки VPN-трафика восстановите оба флага в каноническом
`install.config` и запускайте обычный `make deploy` без `RECOVER_VPN_WITHOUT_HAPP_PING=1`.
Так следующая полная замена включает relay ping и Happ publication, включая сохранённые
cloud exit. `make verify-relay` проверяет передачу данных, но сам по себе не подтверждает
публикацию Happ ping; для неё проверьте отдельный ping endpoint в Happ после выкладки.
Для этого сценария bridge должен работать на Linux amd64; неподдерживаемая
архитектура останавливает замену до fencing.

Bridge сначала запускается без `happ_exit_ping`, даже если канонический конфиг
запрашивает публикацию. На сохранённых cloud exit отдельная транзакция меняет
только бинарник relay и `exit_ping` в прежнем spec, сохраняя UUID, сертификат,
окружение, unit и firewall. Приватные backups/receipts и ограниченный systemd
worker обеспечивают проверку результата и откат собственного изменения при
сбое. Снимок привязок повторно проверяется под lifecycle lease и drain.
Lease освобождается после успешной публикации либо после подтверждённого
останова stage/publish worker, отключения публикации и отката всех изменённых
exit. Если cleanup не подтверждён, lease остаётся активным и блокирует новые
операции до ручного восстановления.
До acquire сохраняются и fsync-ятся identity установщика и stage receipt. Отдельная
operation-bound блокировка наследуется удалённым acquire-процессом: stop записывает
durable cancellation marker и ждёт окончания acquire/dispatch, затем подтверждает
останов systemd worker. Это закрывает гонку, когда SSH-команда ещё захватывает lease,
а unit stage worker ещё не создан.

Публикация включается после проверки виртуального HTTP-назначения через каждый
включённый exit кандидатом встроенного Xray. Это изолированная проверка на bridge,
а не приёмка публичного listener или GUI Happ; их проверяют отдельно. При ошибке
публикация остаётся выключенной. Подробнее о метрике и параметрах —
[проверка задержки Happ](happ.md#проверка-задержки-до-exit).
Отказ изолированной пробы сохраняет только безопасную категорию причины
(например, ошибку сборки Xray, недоступность exit или некорректный HTTP-ответ);
секретные параметры конфигурации и вывод Xray не передаются в локальный журнал.

Hidden CLI изолированной пробы резервирует исходный stdout только для одного
JSON receipt, а stdout зависимостей направляет в stderr до загрузки Xray config.
Это действует лишь в отдельном процессе команды: предупреждения холодного запуска
и поздние асинхронные логи не должны повреждать receipt. Вызывающая сторона
по-прежнему требует успешный exit code и строго один JSON document.

## Источники

[ADR 0023](adr/0023-destructive-production-replacement.md),
[установка и эксплуатационная автоматизация](automation.md),
[перенос bridge](bridge-migration.md).
