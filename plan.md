# obfvpn — план разработки

## Фаза 1 — Core (сейчас)

Цель: минимальный рабочий туннель с профилем формы трафика.

### Компоненты

- `native/src/*.c` — одно ядро: режим сервер/клиент из `profile.mode`, TUN + UDP, шейпер, HELLO, (опц.) control PDU
- `profile.json` / `client/examples/` — описание формы трафика
- `native/Makefile`

### Что делает Фаза 1

- Читает профиль из JSON
- Открывает TUN интерфейс
- Слушает UDP порт (сервер) / коннектится к серверу (клиент)
- Разбивает поток на пакеты фиксированного размера (packet_size из профиля)
- Паддит пакеты до нужного размера
- Собирает пакеты обратно на другой стороне

### Формат wire-пакета (Фаза 1)

```
[2 байта: seq_id] [2 байта: real_len] [N байт: payload + padding]
```

- `seq_id` — порядковый номер для сборки
- `real_len` — реальная длина данных внутри
- `N` = packet_size из профиля

### Формат профиля (Фаза 1)

```json
{
  "server":      "1.2.3.4",
  "port":        5555,
  "packet_size": 512,
  "pad_mode":    "fixed"
}
```

---

## Фаза 2 — Расширение профиля

Добавляем больше режимов формы трафика.

### Новые поля профиля

```json
{
  "pad_mode":            "sequence",
  "packet_sequence":     [512, 512, 1024, 256, 512],
  "inter_packet_delay":  0,
  "dummy_packets":       false,
  "dummy_interval_ms":   500
}
```

### pad_mode варианты

| Режим      | Описание                                     |
|------------|----------------------------------------------|
| `fixed`    | все пакеты одного размера                    |
| `random`   | случайный размер в диапазоне [min, max]      |
| `sequence` | размеры по списку, зацикливаются             |

---

## Фаза 3 — Android / iOS

- **iOS:** каталог `client/ios/` — Network Extension, Swift, тот же wire-формат и HELLO (каркас + README).
- **Android:** каталог `client/android/` — задел под VpnService.

### Android (план)

- Ядро туннеля на Go (gomobile) или порт логики
- Java/Kotlin wrapper поверх VpnService API
- Читает тот же profile.json

### iOS

- Network Extension (Packet Tunnel), учётная запись Apple Developer.
- В репозитории: **Swift-каркас** в `client/ios/` (шейпер `fixed`, HELLO-байты); полный UDP+`packetFlow` — следующий шаг в Xcode.
- Вариант с общей Go-библиотекой (gomobile) остаётся альтернативой в плане.

### Порядок (гибкий)

1. Общая логика: уже в `native/` (C); при желании — порт в Go для мобильных.
2. Android приложение (`client/android/`).
3. Довести iOS NE до полного туннеля (`client/ios/`).

---

## Что намеренно откладываем

- Шифрование (не в scope)
- Аутентификация (пока по IP + порту)
- Множественные клиенты одновременно (Фаза 2+)
- GUI

---

## Зависимости

| Платформа | Зависимости              |
|-----------|--------------------------|
| Linux     | libc, kernel TUN driver  |
| macOS     | libc, utun через System  |
| Android   | Go mobile, NDK           |
| iOS       | Go mobile, Xcode         |
