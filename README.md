# antigravity-ru-bypass

Обход региональной блокировки **Google Antigravity** для **Windows** и **macOS** (Apple Silicon).

Google выдаёт экран **«this account is ineligible to use Antigravity… not currently available in your location»** для аккаунтов из неподдерживаемых регионов. Этот набор снимает клиентскую проверку и подсказывает, как завернуть трафик через допущенный регион.

> ⚠️ **Предупреждение.** Это обходит ограничения Google и нарушает их условия использования — аккаунт могут заблокировать. Используете на свой риск.

## Скачай и запусти

### Windows (один файл)

1. Скачайте **`AgPatch-GUI.exe`** из [Releases](https://github.com/Abilka/antigravity-ru-bypass/releases) (или соберите `windows/build-gui.bat`).
2. Если **SmartScreen** ругается: «Подробнее» → «Выполнить в любом случае» (подписи нет; исходники открыты в репозитории).
3. Полностью закройте Antigravity.
4. Запустите `AgPatch-GUI.exe` → путь обычно находится сам → **«Пропатчить»**.
5. Запустите Antigravity и войдите.

Откат: та же программа → **«Восстановить»** (нужен `language_server.exe.bak`).

Если установка в Program Files и нет прав записи — кнопка **«От администратора»**.

После **каждого обновления** Antigravity снова запускайте патчер.

Ничего дополнительно ставить не нужно: используется встроенный .NET Framework 4.x (Windows 10/11).

### macOS (двойной клик)

1. Скачайте архив релиза (папка `macos/`) или клонируйте репозиторий.
2. Полностью закройте Antigravity (Cmd+Q).
3. Дважды кликните **`macos/AgPatch.command`** (меню: патч / откат / проверка)  
   или сразу **`macos/patch.command`**.
4. Если **Gatekeeper** не пускает: ПКМ по файлу → «Открыть» → «Открыть»,  
   либо `xattr -dr com.apple.quarantine macos/`.
5. Нужны системный **Python 3** и **codesign** (Command Line Tools: `xcode-select --install`).
6. Включите VPN (см. ниже) и войдите в Antigravity.

Откат: `macos/restore.command` или пункт «Восстановить» в `AgPatch.command`.

## Как это работает

Методы на Windows и macOS **разные** (разные бинарники), цель одна — убрать клиентский экран «ineligible / not available in your location».

| ОС | Файл | Метод |
|----|------|--------|
| **Windows** | `language_server.exe` | 6 байт в `PersonalAuthValidator.Validate`: `cmp [rax+8],0 / je` → `mov [rax+8],1 / nop nop`. Поиск места через Go **pclntab** (или сигнатуру). |
| **macOS** | `language_server` | Переименование protobuf-поля `ineligible` → `inexigible` (10 байт, та же длина) + ad-hoc `codesign`. |

В обоих случаях рядом создаётся **`.bak`**. Патчер пишет только в копию логики запасного файла; «живой» оригинал Apple/Google не трогается до явной записи в установленный `language_server`.

### Сеть — обязательно отдельно

Одного патча **недостаточно** для ответов моделей: сервер режет по локации. Заверните через VPN/прокси в допущенном регионе хотя бы:

```
cloudcode-pa.googleapis.com
daily-cloudcode-pa.googleapis.com
aicode.googleapis.com
```

## Файлы

| Путь | Назначение |
|------|------------|
| `windows/AgPatch-GUI.exe` | *(сборка)* один файл с окном: путь, статус, Патч / Восстановить, лог |
| `windows/AgPatchCore.cs` | движок патча PE/Go |
| `windows/AgPatchGui.cs` | WinForms UI |
| `windows/AgPatchCli.cs` | опциональный консольный вход |
| `windows/build-gui.bat` / `build.sh` | сборка |
| `windows/README_windows.txt` | подробности Windows |
| `windows/tools/agybin.py` | разбор неизвестных сборок (Python + capstone) |
| `macos/agpatch.py` | патчер macOS |
| `macos/AgPatch.command` | двойной клик — меню |
| `macos/patch.command` / `restore.command` | патч / откат в один клик |
| `macos/README_macos.txt` | подробности macOS |

## Сборка Windows из исходников

На Windows (без Visual Studio):

```bat
windows\build-gui.bat
```

На Linux с mono: `windows/build.sh`.

## Известные ограничения

- После автообновления Antigravity бинарник снова стоковый — патч нужно повторить.
- **Windows:** устаревший `.bak` от прошлой версии при новом патче **не удаляется**, а переименовывается в `.bak.YYYYMMDD-HHMMSS`, затем пишется свежий `.bak`.
- **macOS:** текущий `agpatch.py` по умолчанию **не перезаписывает** существующий `.bak`. Если после обновления остался старый `.bak`, проверка «сравнить с .bak» может откатить **старую** сборку поверх новой. Имеет смысл перед патчем новой версии временно убрать/переименовать `.bak` или доработать патчер по аналогии с Windows (пока не сделано в этом PR-ветке без отдельного запроса).
- GUI собрана через mono на Linux; финальную проверку на реальной Windows с установленным Antigravity нужно сделать у себя.

## Благодарности

macOS field-rename — подход из сообщества, в частности [confeden/Antigravity](https://github.com/confeden/Antigravity). Windows-движок — логика AgPatch (pclntab + точечная правка инструкции).

## Лицензия

Публикуется как есть, без каких-либо гарантий. См. предупреждение выше.
