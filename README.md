# OpenFlux AntiNet Module

**Русский** | [English](README.en.md)

Внешний протокол-модуль [OpenFlux](https://github.com/wlruscfd/openflux-server) (клиентская сторона) для системы модулей AntiNet. Собирает helper-библиотеку для Android (`libopenfluxhelper.so`, c-shared через Android NDK) и исполняемые helper-бинари для desktop (`Windows`, `Linux`, `macOS`).

## Место в OpenFlux

- Вендорит публичный срез пакетов [openflux-server](https://github.com/wlruscfd/openflux-server) в `examples/moduleopenflux/native/openflux/` и встроенные подписанные пакеты (`bitrix` 1.1.4, `pruffme` 1.3.2, `bitrix-call` 1.5.4) из [openflux-transports](https://github.com/wlruscfd/openflux-transports).
- Индекс автообновления модулей для AntiNet хранится в [`antinet-module.json`](antinet-module.json) (версия `1.6.2`, тег релиза `v1.6.2`).
- Детали ссылок `openflux://`, список транспортов (по умолчанию `dion`) и расхождения с сервером описаны в [README модуля openflux](examples/moduleopenflux/README.md).

## Быстрый старт и сборка

Убедитесь, что установлен Go нужной версии и (для Android) Android NDK:

```bash
# Проверка установленного тулчейна (Go / NDK / компилятор)
python build.py --doctor

# Сборка для Android (arm64-v8a) и Linux desktop
python build.py --os android --module openflux --abis arm64-v8a
python build.py --os linux --module openflux

# Сборка под все поддерживаемые платформы и упаковка release-бандлов
python build.py --os all --module openflux -y
python build.py --module openflux --bundle
```

## Проверка и обновление ядра

```bash
# Тесты helper-пакета с временно инжектированными канонами shared/*
python build.py --module openflux --test

# Из смежного ../openflux-transports — сверка встроенных подписанных .flux
python ../openflux-transports/tools/check.py --antinet .

# Трёхстороннее слияние новой ревизии апстрима openflux-server (инструкция обязательна!)
python build.py --module openflux --bump <git-ref>
```

Перед любым `--bump` прочитайте [UPGRADE.md](UPGRADE.md): модульные файлы (`main.go`, `scriptfetch.go`) и минимальные локальные патчи должны оставаться отдельной стороной слияния.

## Структура репозитория

| Путь | Назначение |
| --- | --- |
| `build.py` | Единый сборщик, `--doctor`, `--test`, `--bundle`, `--bump` и `--package` |
| `examples/moduleopenflux/` | Исходники модуля `openflux`, дескриптор [`module.json`](examples/moduleopenflux/module.json), срез `native/openflux/`, `dist/` и `dist-release/` |
| `shared/` | Каноны AntiNet (`offtun`, `protect`, `lifecycle`, `hostproto`, `entry`, `socks5`, `dns`), временно инжектируемые при сборке |
| `tools/build-module.py` | Низкоуровневая кросс-компиляция `.so` под Android ABI |
| `antinet-module.json`, `antinet-module.example.json` | Рабочий и шаблонный манифесты автообновления AntiNet |
| `UPGRADE.md` | Процедура обновления вендорного кода из апстрима |

## Известные ограничения

- Работает только TCP (без UDP/QUIC в AntiNet helper: `socks5Udp: false`), поэтому протоколы вроде WireGuard/Hysteria2/TUIC поверх модуля не идут.
- Модуль реализует только клиентскую часть — для работы нужен собственный `openflux-server` или поддерживаемая комната/документ.
- Контрактные документы `MODULE_API.md` и `PORTING.md`, которые копирует `build.py --package`, относятся к родительскому репозиторию AntiNet (`module_system/`) и в этот автономный репозиторий не входят.

## Лицензия

Модуль `openflux` — GNU General Public License v3.0 or later ([LICENSE](examples/moduleopenflux/LICENSE), [NOTICE](examples/moduleopenflux/NOTICE)); сборочные скрипты `build.py` / `tools/build-module.py` — MIT.
