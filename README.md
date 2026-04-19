# obfvpn

Минималистичный VPN-туннель **без шифрования**: узлы договариваются о **форме** UDP-пакетов (размер, паддинг, порт) через `profile.json` и короткий бинарный **HELLO/ACK** перед трафиком. Цель — усложнить сигнатурный анализ, а не дать криптостойкость.

---

## Структура репозитория

| Каталог | Содержимое |
|---------|------------|
| **`native/`** | Ядро на C для **Linux и macOS** (`Makefile`, `src/`): один бинарник `obfvpn`, режим задаётся полем `mode` в профиле. |
| **`server/`** | Материалы для **эксплуатации сервера**: пример профиля, README по запуску и деплою. |
| **`client/ios/`** | **Каркас** iOS (Network Extension): Swift-файлы + README по сборке в Xcode. |
| **`client/android/`** | Зарезервировано под Android-клиент (см. README внутри). |
| **`client/examples/`** | Примеры JSON-профилей для клиента. |
| **`plan.md`** | Исторический план по фазам. |

Сборка с корня репозитория:

```bash
make          # вызывает make -C native
make clean
```

Бинарник: **`native/obfvpn`**.

---

## Как это работает (схема)

```
[ IP стек / приложение ]
          │
          ▼
    [ TUN / utun ]  ←── native (Linux/macOS) или NE (iOS — в разработке)
          │
          ▼
    ┌─────────────┐
    │   obfvpn    │  profile.json: port, packet_size, pad_mode, …
    │  + shaper   │
    │  + HELLO    │
    └─────────────┘
          │ UDP (обфусцированная длина/паддинг)
          ▼
      [ сеть ]
```

---

## Профиль (`profile.json`)

Все основные параметры задаются **только в JSON** (без `--local-ip` в командной строке).

Обязательные поля:

| Поле | Описание |
|------|----------|
| `mode` | `"client"` или `"server"` |
| `local_ip` / `peer_ip` | **Сервер:** оба обязательны — пара адресов TUN. **Клиент:** можно **опустить** или указать `"0.0.0.0"` — тогда адреса приходят с сервера в **HELLO/ACK** (см. ниже). Если заданы явно, поведение как раньше: TUN поднимается с этими адресами, handshake после открытия TUN. |
| `port` | UDP-порт |
| `packet_size` | **Клиент:** предложение в HELLO; ключ можно опустить или `0` — тогда в wire уходит значение по умолчанию `OBF_PROFILE_DEFAULT_CLIENT_PACKET_PROPOSAL` (1200), см. `native/src/profile.h`. **Сервер:** по умолчанию поле **игнорируется** для формы трафика: размер и `pad_mode` берутся из HELLO клиента на сессию. Чтобы снова требовать совпадения с JSON (жёсткий режим), задайте **`"strict_client_wire_shape": true`** и укажите здесь же валидный `packet_size` и `pad_mode`. |
| `pad_mode` | `fixed` \| `random` \| `sequence` — у **клиента** задаёт предложение в HELLO; у **сервера** в negotiate-режиме фактическое значение приходит из HELLO (поле в JSON сервера не влияет, пока не включён `strict_client_wire_shape`). |
| `strict_client_wire_shape` | Только **сервер**, опционально. `true` — HELLO каждого клиента должен совпасть с `packet_size` и `pad_mode` из этого JSON (старый «замкнутый» режим). По умолчанию ключ отсутствует или `false` — согласование только из HELLO. |

Для **клиента** дополнительно нужен **`server`** — IPv4 хоста VPN.

### Динамические `local_ip` / `peer_ip` на клиенте

Если клиенту нужен адрес из пула подсети сервера или шлюз в туннеле без жёсткой прописки в JSON, он шлёт HELLO с **`proto_ver = 2`** (только когда нужен **`peer_ip` с сервера**; только динамический **`local_ip`** — по-прежнему **`proto_ver = 1`** и 16-байтный ACK). Сервер с новым кодом отвечает **расширенным ACK (20 байт)**: байты **12–15** — IPv4 клиента в туннеле (network order), **16–19** — IPv4 сервера на TUN (gateway → в профиль как `peer_ip`). **Swift/iOS-клиент** при отсутствии ответа на proto 2 повторяет HELLO с proto 1 и подставляет **`peer_ip` эвристикой `x.y.z.1`** по выданному `local_ip` (типичный /24; иначе задайте `peer_ip` вручную). Нативный `obfvpn` на C: расширенный ACK при обновлённом сервере; только `local_ip` из пула — совместимо со старым сервером.

Опционально: `routes`, `direct_hosts`, `disable_ipv6`, **`control_key`** / **`control_fifo`** (сервер: FIFO с командами `ADD`/`DEL`/`FLUSH` для динамических маршрутов на клиенте), интервалы логов `stats_interval_sec`, `net_refresh_interval_sec`, `hist_interval_sec`.

Примеры:

- Клиент: `client/examples/profile.client.json`
- Сервер: `server/profile.example.json`

---

## Wire-формат шейпера (кратко)

```
[ seq_id: 2 B BE ][ real_len: 2 B BE ][ payload + padding до packet_size ]
```

Подробности и поведение `random` — в `native/src/shaper.c`.

---

## Запуск (Linux / macOS)

Требуются права **root** (TUN, маршруты; на сервере Linux — ещё `iptables` в `setup.c`).

```bash
sudo ./native/obfvpn --profile profile.json
# или
sudo ./native/obfvpn profile.json
# сервер без JSON: только CLI — подсеть TUN и UDP-порт (форма трафика из HELLO клиента)
sudo ./native/obfvpn --server --subnet 10.8.0.0/24 --listen 5555
```

У **клиента** в HELLO уходят его `packet_size`, `pad_mode`, `port`. Сервер в режиме **`--server`** (CLI) берёт пару адресов TUN из **`--subnet`** и согласует шейпер по HELLO. Сервер с **JSON** по умолчанию так же **принимает форму из HELLO**; жёсткая сверка с полями JSON только при **`strict_client_wire_shape`: true** — иначе несовпадение не даёт NAK из‑за числа в `packet_size` в файле.

---

## Платформы

| Платформа | Код | Статус |
|-----------|-----|--------|
| Linux | `native/src/tun.c`, `setup.c` | Клиент + сервер |
| macOS | то же ядро | Клиент + сервер (NAT сервера — вручную при необходимости) |
| iOS | `client/ios/ObfVpn/` | Готовый **ObfVpn.xcodeproj**: кнопка «Подключить», HELLO + fixed shaper + packetFlow (см. `client/ios/README.md`) |
| Android | `client/android/` | Пока только README-заготовка |

---

## Что это **не** делает

- Не шифрует полезную нагрузку.
- Не даёт полноценной аутентификации пользователей (только согласование формы и опциональный `control_key` для служебных PDU).
- Не заменяет WireGuard/OpenVPN по модели угроз.

---

## Дополнительно

- Деплой и заметки по серверу: **`server/README.md`**.
- Сборка iOS: **`client/ios/README.md`**.
