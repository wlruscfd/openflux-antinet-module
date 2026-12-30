# moduleopenflux — модуль OpenFlux (TCP-туннель поверх мессенджеров)

**Русский** | [English](README.en.md)

> Порт клиентской половины [OpenFlux](https://github.com/p1neappleXpress/OpenFlux) (GPL-3.0) в
> companion-модуль AntiNet. Контракт модулей — `MODULE_API.md` в базовом репозитории AntiNet; раскладка и сборка — [корневой README](../../README.md).

Трафик уходит не по своему сетевому протоколу, а **сообщениями внутри сервиса-носителя**: звонком
или конференцией, документом или доской. Снаружи это выглядит как обычная работа в сервисе, а не как
VPN. На той стороне нужен **свой exit-node OpenFlux** — модуль это только клиент.

```
sing-box → SOCKS5 → gVisor netstack → сырые IPv4-пакеты → транспорт → exit-node
```

## Ссылка

```
openflux://import?data=<base64url-JSON без паддинга>                        — форк openflux-server
openflux://<mailru|mts|telemost|cupsonline|ktalk|dion|script|bitrix|pruffme|bitrix-call>?url=<адрес>[&key=<токен ключа>&e2e=1][#Имя]
```

Схема ОДНА (`openflux`), транспорт — первый сегмент ссылки. Для обычной ссылки транспорт обязателен:
пустой или неизвестный тип — явная ошибка. В `import`-ссылке без поля `transport` подставляется
живой дефолт `dion`. Параметр `url` — адрес документа, доски, комнаты или список комнат в формате
соответствующего транспорта.

`ktalk` и `dion` собираются встроенными Go-транспортами (batched-кодек; E2E для них не
поддерживается). `bitrix`, `pruffme` и `bitrix-call` — script-транспорты: helper скачивает подписанный
пакет из каталога `openflux-transports`, проверяет подпись официального ключа проекта (с учётом
ротации ключей) и запускает его в goja. Встроенные пакеты узла в `nodeagent/scriptpkgs` — `bitrix`
1.1.4, `pruffme` 1.3.2 и `bitrix-call` 1.5.4.

Форма `import` — ссылка, которую выдаёт controlplane форка
[openflux-server](https://github.com/wlruscfd/openflux-server) на созданный ключ (админ-панель /
Android-приложение форка, кнопка «Поделиться профилем»). `data=` — тот же JSON, что и в
`buildDeepLink` форка: `{"name","mode":"key","control_url","key_token","doc_url","transport"}`.
`doc_url`/`transport` читаются прямо из ссылки — модуль НЕ ходит на `control_url` за ними (см.
`decodeImportLink` в `main.go`), ровно как и Android-приложение форка не ходит.

Поддерживаются транспорты сервера: `mailru`, `mts`, `telemost`, `cupsonline`, `ktalk`, `dion`,
`script`, `bitrix`, `pruffme`, `bitrix-call`. Из ссылки читаются и `key_token` с
`e2e_encryption`: если ключ создан со сквозным шифрованием, exit-node ждёт зашифрованный поток, и
модуль обязан зашифровать свой — иначе транспорт поднимется, а кадры друг друга стороны не разберут
(со стороны хоста это выглядит как «не подключается»). Упаковка и шифрование собираются так же,
как в клиенте сервера (`buildTransport` в `main.go`, образец — `mobile.buildTransport`).

## Раскладка

| Файл / каталог | Зона |
|---|---|
| **`module.json`** | дескриптор: схема `openflux`, `socks5`+`dnsResolver` (каноны), `handoverMode: signal` + `hostEvents: [handover, netlost, netback, stall, dns]` (§2.8), `pingTimeoutSec: 60`, три настройки (`dialTimeoutSec`/`keepAliveSec`/`debugLog`) |
| **`native/openflux/cmd/helper/main.go`, `scriptfetch.go`** | **модульные файлы**: грамматика ссылки, `realMain`, `moduleCall`, SOCKS5-транспорт поверх туннеля, protected-резолвер dial-таргетов, доставка подписанных script-пакетов из каталога |
| `native/openflux/transport/`, `network/`, `utils/`, `nodetunnel/` | **дословные копии [openflux-server](https://github.com/wlruscfd/openflux-server)** — выборка публичного среза, включая авторские комментарии. Бамп = перезапись файлов, сверка `diff --strip-trailing-cr` |
| `native/openflux/nodeagent/scriptpkgs/` | встроенные подписанные пакеты узла: `bitrix` 1.1.4, `pruffme` 1.3.2, `bitrix-call` 1.5.4 |
| `dist/` | билды. Gitignored |

**Платформенного кода и build-тегов у модуля нет ни одного.** Точки входа (`shared/entry`),
разговор с хостом (`shared/hostproto`), жизненный цикл (`shared/lifecycle`), protect/off-TUN
(`shared/protect` + `shared/offtun`), SOCKS5 (`shared/socks5`) и резолвер (`shared/dns`) —
каноны, которые `build.py` инжектит перед сборкой и удаляет после.

## Откуда берётся вендорный код

Источник — **[openflux-server](https://github.com/wlruscfd/openflux-server)** (публичный срез
`r3/public-wave-a`, ревизия `d031a60d0866f448e31ce7b71fe919746d79ee3a`). Модуль берёт выборку
файлов, уже лежащих в `native/openflux`: новые файлы апстрима бамп не приносит автоматически.
В 1.6.2 сознательно добавлены новые файлы публичного среза, нужные ядру: `transport/dion/options.go`,
`transport/dion/multi.go`, миграция `controlplane/internal/db/migrations/0015_remove_obsolete_transports.sql`
и сопутствующие тесты/инструменты `transport/script/cmd/*`.

**Эти файлы копируются побайтово, включая авторские комментарии.** Свои комментарии и правки внутрь
вендорных файлов не вносятся — всё модульное живёт в отдельных файлах рядом
(`cmd/helper/main.go`, `cmd/helper/scriptfetch.go`).

### Единственные расхождения с форком

| Где | Что и почему |
|---|---|
| `cmd/helper/main.go`, `cmd/helper/scriptfetch.go`, `cmd/helper/link_test.go` | НАШИ файлы целиком: грамматика ссылки, `realMain`/`moduleCall`, SOCKS5 поверх туннеля, доставка подписанных script-пакетов из каталога. Он же связывает вендорный код с платформой — `transport.SetProtector(protectFdFunc(...))` и подмена `net.DefaultResolver` (Husi-pattern: UID helper'а ВКЛЮЧЁН в TUN, поэтому незащищённый сокет транспорта ушёл бы в туннель, который транспорт сам же и поднимает). Серверы DNS берутся от хоста, а не из вендорного хардкода |
| `native/openflux/transport/cupsonline/cupsonline.go` | локальная правка: subject/dial-hint и `transport.ReportDial` при отказе комнаты (публичный срез этого не несёт) |
| `native/openflux/transport/protect.go` | локальная правка: обёртка `netbind.Wrap` вокруг protected-диалера |
| `native/openflux/nodetunnel/rawsocket_linux.go` | локальная правка: убран отладочный дамп отклонённых пакетов (приватность) |
| `native/openflux/transport/phpbox/phpbox/` | модульный phpbox-клиент, которого нет в публичном срезе |

## Сборка

```bash
python build.py --os android --module openflux --abis arm64-v8a   # .so (c-shared)
python build.py --os linux   --module openflux                    # desktop
python build.py --os all     --module openflux -y                 # всё сразу
```

`-ldflags=-checklinkname=0` прописан в `module.json` (`build.ldflags`) и подставляется сам.

## Известные ограничения

- **Только TCP.** UDP/QUIC через этот туннель не ходят — значит, UDP-протоколы (hysteria2, tuic,
  wireguard) каскадом за OpenFlux не работают.
- **Нужен свой exit-node.** Публичных нет; ссылка без работающей той стороны подключится «в никуда».
- **Хендовер — `signal`.** При смене сети хост шлёт событие `handover`/`netback`/`stall`, helper
  переустанавливает транспорт через `ForceReconnect`, не пересоздавая процесс и SOCKS5-листенер.
