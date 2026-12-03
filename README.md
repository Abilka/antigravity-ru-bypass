# antigravity-ru-bypass

Обход региональной блокировки **Google Antigravity** для macOS (Apple Silicon, arm64).

Google выдаёт экран **«this account is ineligible to use Antigravity… not currently available in your location»** для аккаунтов из неподдерживаемых регионов. Этот набор снимает клиентскую проверку и подсказывает, как завернуть трафик через допущенный регион.

> ⚠️ **Предупреждение.** Это обходит ограничения Google и нарушает их условия использования — аккаунт могут заблокировать. Используете на свой риск.

## Как это работает

Патч переименовывает в бинарнике `language_server` protobuf-поле, на котором клиент строит вердикт «аккаунт не допущен»:

```
ineligible  ->  inexigible     (ровно 10 байт, та же длина)
```

Замена глобальная и согласованная — одновременно меняются имя поля в protobuf-дескрипторе и Go struct-теги (`name=…`, `json=…`, `json:"…"`). Сервер по-прежнему присылает JSON с ключом `ineligibleTiers`, а клиент ищет `inexigibleTiers`, поля не находит и считает, что непригодных тарифов нет. Экран блокировки не строится.

Размер файла не меняется, layout и смещения те же, откат из `.bak` — байт-в-байт. Метод совпадает с [confeden/AI Unlocker](https://github.com/confeden/Antigravity) (field rename).

## Сеть — обязательно отдельно

Одного патча **недостаточно** для рабочих ответов моделей: сервер Google дополнительно режет запросы по локации. Три хоста нужно завернуть через выход в допущенном регионе (VPN / прокси):

```
cloudcode-pa.googleapis.com
daily-cloudcode-pa.googleapis.com
aicode.googleapis.com
```

Поднимите VPN в поддерживаемой стране и направьте на него хотя бы эти три хоста (или весь трафик), затем пользуйтесь Antigravity.

## Требования

- macOS на Apple Silicon (M1/M2/M3/…)
- Python 3 (системный; `xcode-select --install` при первом запуске, если попросит)
- `codesign` (из тех же Command Line Tools) — для переподписи после патча

Сторонних модулей Python не нужно.

## Использование

1. Полностью закройте Antigravity (Cmd+Q).
2. Дважды кликните `macos/patch.command` или запустите:
   ```bash
   python3 macos/agpatch.py
   # либо явный путь:
   python3 macos/agpatch.py "/Applications/Antigravity.app/Contents/Resources/bin/language_server"
   ```
3. Дождитесь сообщения «Пропатчено: N вхождений …» и «Переподписано ad-hoc».
4. Включите VPN в допущенном регионе (см. выше).
5. Запустите Antigravity и войдите.

После каждого обновления Antigravity файл перезаписывается — запустите патч снова.

### Другие команды

```bash
python3 macos/agpatch.py --check    [путь]   # состояние, без записи
python3 macos/agpatch.py --restore  [путь]   # вернуть оригинал из .bak
python3 macos/agpatch.py --kill     [путь]   # закрыть Antigravity и пропатчить
```

## Откат

Дважды кликните `macos/restore.command` или `python3 macos/agpatch.py --restore`. Вернётся точная копия из `language_server.bak` с исходной подписью Apple. Файл `.bak` создаётся при первом патче и не перезаписывается.

## Файлы

| Файл | Назначение |
|------|------------|
| `macos/agpatch.py` | патчер (чистый Python 3, без зависимостей) |
| `macos/patch.command` | двойной клик — пропатчить |
| `macos/restore.command` | двойной клик — откатить |
| `macos/patch.sh` / `macos/restore.sh` | то же из терминала |
| `macos/README_macos.txt` | подробная инструкция |

## Благодарности

Метод переименования поля основан на подходе из открытых репозиториев сообщества, в частности [confeden/Antigravity](https://github.com/confeden/Antigravity).

## Лицензия

Публикуется как есть, без каких-либо гарантий. См. предупреждение выше.
