#!/bin/bash
# Один двойной клик: меню патч / откат / проверка.
cd "$(dirname "$0")" || exit 1
export LANG="${LANG:-ru_RU.UTF-8}"
echo "=== AgPatch для macOS ==="
echo "1) Пропатчить"
echo "2) Восстановить из .bak"
echo "3) Только проверить состояние"
echo "0) Выход"
printf "Выбор [1]: "
read -r choice
choice="${choice:-1}"
case "$choice" in
  1) python3 agpatch.py ;;
  2) python3 agpatch.py --restore ;;
  3) python3 agpatch.py --check ;;
  0) exit 0 ;;
  *) echo "Неизвестный выбор"; exit 1 ;;
esac
code=$?
echo ""
echo "Готово (код $code). Можно закрыть окно."
read -n 1 -s -r -p "Нажмите любую клавишу..."
echo ""
exit $code
