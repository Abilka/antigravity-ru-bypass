========================================================================
AgPatch для macOS (Apple Silicon, arm64) — патчер language_server
Google Antigravity
========================================================================

ЧТО ЭТО ДЕЛАЕТ
--------------
Патч переименовывает в бинарнике protobuf-поле, на котором клиент строит
вердикт «аккаунт не допущен»:

  ineligible  ->  inexigible     (ровно 10 байт, та же длина)

Замена глобальная и согласованная: одновременно меняются
  • имя поля в protobuf-дескрипторе (`ineligible`, `ineligible_tiers`, …)
  • Go struct-теги  name=… / json=… / json:"…"
После этого сервер по-прежнему присылает JSON с ключом ineligibleTiers,
а клиент ищет inexigibleTiers — поля не находит и считает, что
«непригодных тарифов нет». Экран ineligibility не строится.

Размер файла не меняется, смещения и layout те же. Откат из .bak —
байт-в-байт. Метод совпадает с confeden/AI Unlocker (field rename).

ВНИМАНИЕ. Это обходит клиентскую часть ограничения Google. Так вы
нарушаете условия использования; аккаунт могут заблокировать.
Применяете на свой риск.

СЕТЬ — ОБЯЗАТЕЛЬНО ОТДЕЛЬНО
---------------------------
Одного патча бинарника НЕДОСТАТОЧНО для рабочих ответов моделей.
Сервер Google дополнительно режет запросы по локации (ошибка вроде
400 «location not supported»). Три хоста нужно завернуть через выход
в ДОПУЩЕННОМ регионе (VPN / прокси), иначе вход может пройти, а чат —
нет:

  cloudcode-pa.googleapis.com
  daily-cloudcode-pa.googleapis.com
  aicode.googleapis.com

Этот патчер сеть сам НЕ настраивает. Поднимите VPN (Happ/INCY и т.п.)
в поддерживаемой стране и направьте на него хотя бы эти три хоста
(или весь трафик), затем уже пользуйтесь Antigravity.

ТРЕБОВАНИЯ
----------
- macOS на Apple Silicon (M1/M2/M3/...).
- Python 3 (системный; при первом запуске macOS может предложить
  Command Line Tools:  xcode-select --install ).
- codesign (из тех же CLT) — для переподписи после патча.
Сторонние модули Python НЕ нужны.

КАК ПОЛЬЗОВАТЬСЯ
----------------
1. Если раньше уже применялся СТАРЫЙ патч (флип флага по адресу
   0x10299DD80) — сначала откатите его: restore.command, либо
   скопируйте language_server.bak поверх language_server вручную.
2. Полностью закройте Antigravity (Cmd+Q).
3. Дважды кликните  AgPatch.command (меню) или сразу patch.command
   (или:  python3 agpatch.py
          python3 agpatch.py "/Applications/Antigravity.app/Contents/Resources/bin/language_server")
4. Дождитесь «Пропатчено: N вхождений …» и «Переподписано ad-hoc».
5. Включите VPN в допущенном регионе (см. выше).
6. Запустите Antigravity и войдите.

После КАЖДОГО обновления Antigravity файл перезаписывается — снова
запустите patch.command.

Другие команды:
  python3 agpatch.py --check    [путь]   состояние, без записи
  python3 agpatch.py --restore  [путь]   оригинал из .bak
  python3 agpatch.py --kill     [путь]   закрыть Antigravity и пропатчить

ОТКАТ
-----
Дважды кликните  restore.command  (или  python3 agpatch.py --restore).
Вернётся точная копия из language_server.bak вместе с исходной
подписью Apple. .bak создаётся при первом патче и не перезаписывается.

ЧТО ИМЕННО МЕНЯЕТСЯ
-------------------
Строка-подстрока (ASCII) во всём файле:

  было:  ineligible
  стало: inexigible

На проверенной сборке (go1.28, arm64 Mach-O, ~197 МБ) это
23 непересекающихся вхождения; из них ключевые:

  • protobuf / Go tag  name=ineligible,proto3,oneof
  • protobuf / Go tag  name=ineligible_tiers,json=ineligibleTiers
                       + json:"ineligible_tiers,omitempty"
  • protobuf descriptor  ..ineligible_tiers..
  • связанные  ineligible_reason / ineligibleReason / ineligibleTiers
    (та же подстрока — тоже переименовываются, это штатно)

Имена типов с заглавной (IneligibleTier, enum INELIGIBLE_*) НЕ
трогаются — в JSON/name-lookup вердикта они не участвуют.

После патча на macOS:
  codesign --remove-signature <файл>
  codesign --force --sign - <файл>
  xattr -d com.apple.quarantine <файл>   (если был карантин)

РЕШЕНИЕ ПРОБЛЕМ
---------------
- «Permission denied» / App Management: System Settings → Privacy &
  Security → App Management (или Full Disk Access) — разрешите
  Терминалу / приложению, из которого запускаете патч. Либо:
      sudo python3 agpatch.py "/Applications/Antigravity.app/..."
- «Повреждено» после патча: патчер уже переподписывает ad-hoc. Если
  система всё равно против:
      xattr -cr /Applications/Antigravity.app
- «Сигнатура не найдена» / неизвестная сборка: Google убрал или
  переименовал поле — этой версии патч не подходит.
- Вход прошёл, а модели отвечают ошибкой локации: не настроен VPN
  на три хоста выше — это ожидаемо, патч тут ни при чём.
- Старый патч (флаг +8) уже стоит: сначала --restore, потом новый
  patch.command.

ФАЙЛЫ
-----
  agpatch.py         — патчер (чистый Python 3, без зависимостей)
  AgPatch.command    — двойной клик: меню (патч / откат / проверка)
  patch.command      — двойной клик: пропатчить
  restore.command    — двойной клик: откатить
  patch.sh / restore.sh
  README_macos.txt   — этот файл
