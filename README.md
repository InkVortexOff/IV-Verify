# IV-Verify

[![Paper](https://img.shields.io/badge/Paper-1.20-2f6fb3?style=flat-square)](https://papermc.io/)
![Minecraft](https://img.shields.io/badge/Minecraft-1.20-3fa34d?style=flat-square)
![Java](https://img.shields.io/badge/Java-17-orange?style=flat-square)
![Version](https://img.shields.io/badge/version-1.0.0-blue?style=flat-square)

Кастомная верификация входа по proof-of-work

[Скачать последний релиз](https://github.com/InkVortexOff/IV-Verify/releases/latest) · [Все релизы](https://github.com/InkVortexOff/IV-Verify/releases) · [Сообщить о проблеме](https://github.com/InkVortexOff/IV-Verify/issues)

## Возможности

- **Кастомная верификация входа по proof-of-work**
- Команда `/verify` — Повторно отправить ссылку или вызвать игрока на проверку
- Гибкая конфигурация (`config.yml`): разделы `auto-reload`, `server`, `verification`, `groups`, `admin`, `audit`.
- Необязательные интеграции: LuckPerms.

## Команды

| Команда | Описание |
| --- | --- |
| `/verify` | Повторно отправить ссылку или вызвать игрока на проверку · `/verify [ник]` |

## Права

| Право | Назначение |
| --- | --- |
| `ivverify.bypass` | Входить без подтверждения |
| `ivverify.admin` | Перезагрузка конфигурации |

## Установка

1. Скачайте `IV-Verify-1.0.0.jar` со страницы релизов.
2. Положите jar в папку `plugins/` сервера Paper.
3. Запустите сервер — конфигурация появится в `plugins/IV-Verify/config.yml`.

## Сборка из исходников

```bash
mvn clean package
```

Для сборки нужен JDK 21 (ProGuard 7.6 не читает jmods от JDK 27).

## Автор

Разработано студией **InkVortexOff**.

## Лицензия

MIT — см. файл [LICENSE](LICENSE).
