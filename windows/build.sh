#!/usr/bin/env bash
# Сборка AgPatch на Linux (mono) или подсказка для Windows.
set -euo pipefail
cd "$(dirname "$0")"
MODE="${1:-gui}"   # gui | cli
OUT_DIR="${2:-.}"

if command -v mcs >/dev/null 2>&1; then
  CSC=(mcs -sdk:4.5 -optimize+)
elif [[ -n "${WINDIR:-}" ]]; then
  for c in \
    "$WINDIR/Microsoft.NET/Framework64/v4.0.30319/csc.exe" \
    "$WINDIR/Microsoft.NET/Framework/v4.0.30319/csc.exe"; do
    [[ -f "$c" ]] && CSC=("$c" /nologo /optimize+) && break
  done
fi

if [[ -z "${CSC[*]:-}" ]]; then
  echo "Нужен mcs (mono) или csc (.NET Framework 4.x)." >&2
  exit 1
fi

mkdir -p "$OUT_DIR"
if [[ "$MODE" == "cli" ]]; then
  OUT="$OUT_DIR/AgPatch-CLI.exe"
  "${CSC[@]}" -target:exe -out:"$OUT" AgPatchCore.cs AgPatchCli.cs
  echo "Built CLI: $OUT"
else
  OUT="$OUT_DIR/AgPatch-GUI.exe"
  "${CSC[@]}" -target:winexe -out:"$OUT" \
    -r:System.Windows.Forms.dll -r:System.Drawing.dll \
    -win32manifest:app.manifest \
    AgPatchCore.cs AgPatchGui.cs
  echo "Built GUI: $OUT"
  ls -la "$OUT"
fi
