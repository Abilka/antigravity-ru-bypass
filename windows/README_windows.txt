AgPatch — патч Google Antigravity (language_server.exe), Windows x64
=====================================================================

Снимает блокировку «Sorry, this account is ineligible to use Antigravity …
not currently available in your location», меняя 6 байт в
language_server.exe. Оригинал сохраняется рядом как language_server.exe.bak.


СКАЧАЙ И ЗАПУСТИ (рекомендуется)
--------------------------------
1. Скачайте AgPatch-GUI.exe (один файл, .NET Framework 4.x уже есть в
   Windows 10/11 — ничего ставить не нужно).
2. Если SmartScreen покажет предупреждение: «Подробнее» → «Выполнить в любом
   случае» (у файла нет цифровой подписи; исходники рядом в репозитории).
3. Полностью закройте Antigravity.
4. Запустите AgPatch-GUI.exe.
5. Путь к language_server.exe обычно находится сам
   (%LocalAppData%\Programs\antigravity\resources\bin\). Иначе — «Обзор…».
6. Нажмите «Пропатчить». В логе должно появиться «Готово…».
7. Запустите Antigravity и войдите.

После КАЖДОГО обновления Antigravity файл снова становится оригиналом —
откройте AgPatch-GUI.exe и нажмите «Пропатчить» ещё раз.

Если Antigravity стоит в Program Files и патчер пишет про права —
кнопка «От администратора», затем снова «Пропатчить».


ОТКАТ
-----
В том же окне — «Восстановить» (нужен language_server.exe.bak).


ЧТО ИМЕННО МЕНЯЕТСЯ
-------------------
Функция auth_client/authclient.(*PersonalAuthValidator).Validate,
сразу после ValidateAndOnboardAccount:

    80 78 08 00 74 xx    cmp byte ptr [rax+8], 0   ; je ...      оригинал
    C6 40 08 01 90 90    mov byte ptr [rax+8], 1   ; nop ; nop   после патча

Байт +8 в ответе сервера — флаг «аккаунт допущен». Патч записывает 1.
Это обход ограничения Google (риск для аккаунта).

Место ищется по имени функции через Go pclntab (не зависит от сдвигов
при обновлениях) или по байтовой сигнатуре. Старый .bak от другой версии
не затирается молча: он переименовывается в .bak.YYYYMMDD-HHMMSS, затем
создаётся свежий .bak текущего оригинала.


СБОРКА ИЗ ИСХОДНИКОВ
--------------------
build-gui.bat     → AgPatch-GUI.exe   (.NET Framework 4.x csc, без VS)
build-cli.bat     → AgPatch-CLI.exe   (консоль: --check / --restore / --kill)
build.sh          → то же через mono mcs (Linux CI)

Файлы: AgPatchCore.cs (движок), AgPatchGui.cs (окно), AgPatchCli.cs (CLI),
app.manifest (asInvoker), tools/agybin.py (разбор неизвестных сборок).


НА ЧЁМ ПРОВЕРЕНА ЛОГИКА ДВИЖКА (консольная версия автора)
---------------------------------------------------------
Сборка language_server.exe    Размер         Место патча
2026-11-25                    208 390 656    offset 0x306462A
2026-11-27                    214 456 320    offset 0x32261CA

GUI собрана тем же движком; прогон на живой Windows-установке Antigravity
нужно подтвердить у себя.
