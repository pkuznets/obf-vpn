# iOS-клиент obfvpn

Готовый проект Xcode лежит здесь:

```bash
open client/ios/ObfVpn/ObfVpn.xcodeproj
```

1. В Xcode выберите **Team** (Signing) для таргетов **ObfVpn** и **ObfVpnTunnel** — в проекте `DEVELOPMENT_TEAM` пустой под репозиторий.
2. Отредактируйте **`ObfVpn/profile.json`**: `server`, `port`, `packet_size`, `pad_mode` как на сервере. Поля **`local_ip` и `peer_ip` можно не указывать** — тогда расширенный HELLO/ACK с сервера заполнит адрес(а) туннеля (нужен **актуальный** `obfvpn` на сервере из этого репо).
3. Запустите приложение на устройстве, нажмите **Подключить** (первый раз iOS спросит разрешение на VPN).

Расширение гоняет IP между TUN и UDP с шейпером **fixed** (как `native/`). При **`local_ip` / `peer_ip` = 0.0.0.0** сначала **HELLO discovery** (получить адреса из ACK и закрыть `NWConnection`), затем **`setTunnelNetworkSettings`**, затем **второй HELLO** на новом `NWConnection` для данных — иначе после смены маршрутов iOS переводит старый UDP в path migration и `receive` не работает. Полный туннель IPv4: **`0.0.0.0/1` + `128.0.0.0/1`**, плюс **excludedRoutes** только на **`server`** и **`direct_hosts`** (публичные DNS из `NEDNSSettings` **не** исключаются — иначе весь трафик к 1.1.1.1 / 8.8.8.8 обходил бы VPN). Для DNS задано **`matchDomains = [""]`**.

## Деплой на iPhone из терминала

Скрипт **`deploy-iphone.sh`** перед установкой **снимает** приложение с устройства (`devicectl uninstall`) и **удаляет** локальный `ObfVpn/build-iphone`, затем собирает **Release** и ставит `.app`.

```bash
cd client/ios
./deploy-iphone.sh                    # UDID по умолчанию в скрипте — замени при необходимости
./deploy-iphone.sh 00008101-...       # или передай UDID первым аргументом
DEVICE_UDID=... ./deploy-iphone.sh    # или через переменную окружения
```

Расширение **ObfVpnTunnel** удаляется вместе с контейнером приложения при uninstall основного bundle.

## Общий Swift-код и CLI на Mac

Исходники `ObfProfile`, `ObfHandshake`, `ShaperFixed`, `ObfUdpHandshake` лежат в пакете **`client/swift/ObfVpnCore/`**. В Xcode таргет **ObfVpnTunnel** подключает их **симлинками** из `ObfVpnTunnel/*.swift` — один файл на диске, без дублирования.

Сборка и отладка HELLO с компьютера:

```bash
cd client/swift/ObfVpnCore
swift build -c release
.build/release/obfvpn-cli hello ../../../profile.json
# в выводе: HELLO_OK local_ip=… peer_ip=…
```

Дополнительно: `obfvpn-cli wrap <profile.json> <hex>` — один кадр shaper (seq=0) в hex для Wireshark/ручных проверок.

## Логи на устройстве (отладка)

Приложение и extension пишут в **Unified Logging** (`Logger`), подсистема **`myvpn.app.ObfVpn`**, категории **`app`** (UI/VPN manager) и **`tunnel`** (PacketTunnelProvider).

В UI приложения: секция **«Диагностика»** → **«Забрать лог из расширения»** (работает только в состоянии VPN **Подключено**) — забирает кольцевой буфер из Packet Tunnel через `sendProviderMessage` (маршруты, HELLO, первые пакеты TUN↔UDP, ошибки `wrap`/`unwrap`).

- **Xcode:** подключи iPhone → **Window → Devices and Simulators** → выбери устройство → **Open Console** → воспроизведи подключение VPN. В поиске введи `subsystem:myvpn.app.ObfVpn` или `category:tunnel`.
- **Консоль.app** (на Mac): выбери iPhone слева, фильтр по подсистеме `myvpn.app.ObfVpn`.

Сообщения уровня **debug** (например, неразобранный UDP) по умолчанию могут быть скрыты — в схеме **Run** для Debug включи переменную окружения `OS_ACTIVITY_MODE` = `enable` или в Консоли включи «Включить сообщения отладки» для процесса.
