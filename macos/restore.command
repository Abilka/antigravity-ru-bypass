#!/bin/bash
# Двойной клик: возвращает оригинал language_server из .bak.
cd "$(dirname "$0")" || exit 1
echo "=== AgPatch для macOS — откат ==="
python3 agpatch.py --restore "$@"
code=$?
echo ""
echo "Готово (код $code). Можно закрыть окно."
read -n 1 -s -r -p "Нажмите любую клавишу..."
echo ""
exit $code
