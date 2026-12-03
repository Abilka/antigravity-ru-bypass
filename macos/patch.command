#!/bin/bash
# Двойной клик: патчит language_server из Antigravity и переподписывает его.
cd "$(dirname "$0")" || exit 1
echo "=== AgPatch для macOS — патч ==="
python3 agpatch.py "$@"
code=$?
echo ""
echo "Готово (код $code). Можно закрыть окно."
read -n 1 -s -r -p "Нажмите любую клавишу..."
echo ""
exit $code
