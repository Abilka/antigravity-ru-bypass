#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# AgPatch (macOS / Apple Silicon, arm64) — патчер language_server из Google Antigravity.
#
# Метод (как в confeden/AI Unlocker):
#   Глобальная замена подстроки одной длины в бинарнике:
#     b"ineligible"  ->  b"inexigible"
#   Это одновременно правит:
#     - имя protobuf-поля `ineligible` / `ineligible_tiers` в дескрипторе
#     - Go struct-теги  protobuf:"...,name=ineligible_tiers,json=ineligibleTiers,..."
#       и json:"ineligible_tiers,omitempty"
#   Дескриптор и теги остаются согласованы. Сервер по-прежнему шлёт JSON с
#   ключом ineligibleTiers / ineligible, а клиент после патча ищет inexigibleTiers /
#   inexigible — поля не находит, считает «непригодных тарифов нет» → экран
#   ineligible не строится.
#
# Длина та же (10 байт) → размер файла, смещения и layout не меняются.
# Откат из .bak — байт-в-байт.
#
# Имена Go-типов с заглавной (`IneligibleTier`, enum `INELIGIBLE_ACCOUNT`) НЕ
# трогаются — они не участвуют в JSON/name-lookup вердикта.
#
# ВАЖНО — сетевая часть (НЕ входит в этот патч, нужна отдельно):
#   Даже после переименования боевые запросы к моделям сервер режет по локации
#   (400 «location not supported»). Три хоста нужно завернуть через выход в
#   допущенном регионе (VPN / прокси):
#     cloudcode-pa.googleapis.com
#     daily-cloudcode-pa.googleapis.com
#     aicode.googleapis.com
#   Без этого вход может пройти, а ответы моделей — нет.
#
# ВАЖНО для macOS: после правки нужна переподпись ad-hoc (codesign), иначе ядро
# убьёт процесс. .bak хранит оригинал с исходной подписью.
#
# Использование:
#   agpatch.py                  найти language_server и пропатчить
#   agpatch.py <путь>           пропатчить указанный файл
#   agpatch.py --check  [путь]  показать состояние, ничего не писать
#   agpatch.py --restore [путь] вернуть оригинал из <файл>.bak
#   agpatch.py --kill  [путь]   закрыть Antigravity перед записью
#
# Коды возврата: 0 — ок, 1 — ошибка/неизвестная сборка, 2 — неверные аргументы.

import os
import shutil
import struct
import subprocess
import sys

BACKUP_EXT = ".bak"

# Точные литералы confeden (field_signatures / obfstr):
FIELD_FROM = b"ineligible"
FIELD_TO = b"inexigible"
assert len(FIELD_FROM) == len(FIELD_TO) == 10

STD_PATHS = [
    "/Applications/Antigravity.app/Contents/Resources/bin/language_server",
    os.path.expanduser("~/Applications/Antigravity.app/Contents/Resources/bin/language_server"),
]

# Хосты, которые после патча всё равно нужно пускать через допущенный регион.
GATE_HOSTS = (
    "cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.googleapis.com",
    "aicode.googleapis.com",
)


# ------------------------------- утилиты ------------------------------------
def count_occurrences(data, needle):
    if not needle:
        return 0
    n = 0
    i = 0
    while True:
        j = data.find(needle, i)
        if j < 0:
            break
        n += 1
        i = j + len(needle)
    return n


def find_offsets(data, needle):
    """Непересекающиеся вхождения (как confeden replace_all)."""
    out = []
    i = 0
    while True:
        j = data.find(needle, i)
        if j < 0:
            break
        out.append(j)
        i = j + len(needle)
    return out


def replace_all(data, from_, to):
    """In-place замена в bytearray. Возвращает число замен."""
    assert len(from_) == len(to)
    if isinstance(data, bytes):
        raise TypeError("нужен bytearray")
    count = 0
    i = 0
    fl = len(from_)
    while i + fl <= len(data):
        if data[i:i + fl] == from_:
            data[i:i + fl] = to
            count += 1
            i += fl
        else:
            i += 1
    return count


def hexb(data, o, n):
    return " ".join("%02X" % data[o + i] for i in range(n))


# ----------------------------- разбор Mach-O --------------------------------
class MachO:
    """Тонкий Mach-O 64-bit (arm64). Для fat/universal берётся arm64-срез."""

    MH_MAGIC_64 = 0xFEEDFACF
    FAT_MAGIC = 0xCAFEBABE
    FAT_MAGIC_64 = 0xCAFEBABF
    CPU_ARM64 = 0x0100000C
    LC_SEGMENT_64 = 0x19
    LC_CODE_SIGNATURE = 0x1D

    def __init__(self, data):
        self.slice_off = 0
        magic_be = struct.unpack_from(">I", data, 0)[0]
        if magic_be in (self.FAT_MAGIC, self.FAT_MAGIC_64):
            self.slice_off = self._pick_fat(data, magic_be)
        m = struct.unpack_from("<I", data, self.slice_off)[0]
        if m != self.MH_MAGIC_64:
            raise ValueError("не 64-битный Mach-O (magic %08x)" % m)
        (self.magic, self.cputype, self.cpusubtype, self.filetype,
         self.ncmds, self.sizeofcmds, self.flags, _res) = struct.unpack_from(
            "<IIIIIIII", data, self.slice_off)
        if self.cputype != self.CPU_ARM64:
            raise ValueError("не arm64 (cputype %x)" % self.cputype)
        self.segments = []
        self.sections = []
        self.code_sig = None
        self._parse_cmds(data)

    def _pick_fat(self, data, magic):
        wide = magic == self.FAT_MAGIC_64
        nfat = struct.unpack_from(">I", data, 4)[0]
        p = 8
        for _ in range(nfat):
            if wide:
                cputype, _cpusub, offset, _size, _align = struct.unpack_from(">IIQQI", data, p)
                p += 32
            else:
                cputype, _cpusub, offset, _size, _align = struct.unpack_from(">IIIII", data, p)
                p += 20
            if cputype == self.CPU_ARM64:
                return offset
        raise ValueError("в universal-бинарнике нет среза arm64")

    def _parse_cmds(self, data):
        off = self.slice_off + 0x20
        for _ in range(self.ncmds):
            cmd, cmdsize = struct.unpack_from("<II", data, off)
            if cmd == self.LC_SEGMENT_64:
                name = data[off + 8:off + 24].rstrip(b"\0").decode("latin1")
                vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", data, off + 24)
                nsects = struct.unpack_from("<I", data, off + 64)[0]
                self.segments.append((name, vmaddr, vmsize, fileoff, filesize))
                so = off + 72
                for _i in range(nsects):
                    sn = data[so:so + 16].rstrip(b"\0").decode("latin1")
                    sgn = data[so + 16:so + 32].rstrip(b"\0").decode("latin1")
                    addr, size = struct.unpack_from("<QQ", data, so + 32)
                    soff = struct.unpack_from("<I", data, so + 48)[0]
                    self.sections.append((sgn, sn, addr, size, soff))
                    so += 80
            elif cmd == self.LC_CODE_SIGNATURE:
                dataoff, datasize = struct.unpack_from("<II", data, off + 8)
                self.code_sig = (dataoff, datasize)
            off += cmdsize


# ------------------------------- состояние ----------------------------------
def read_state(data):
    """-> 'patched' | 'stock' | 'unknown'"""
    n_from = count_occurrences(data, FIELD_FROM)
    n_to = count_occurrences(data, FIELD_TO)
    if n_from > 0 and n_to == 0:
        return "stock", n_from, n_to
    if n_from == 0 and n_to > 0:
        return "patched", n_from, n_to
    return "unknown", n_from, n_to


def classify_hit(data, off):
    """Грубая метка контекста для --check."""
    window = data[max(0, off - 80):off + 60]
    if b"protobuf:" in window or b'name=ineligible' in window or b"name=inexigible" in window:
        return "go-struct-tag / proto descriptor"
    if b"json=" in window or b'json:"' in window:
        return "json tag"
    # protobuf binary descriptor often has ..field.. pattern with dots
    if b"ineligible_tiers" in window or b"inexigible_tiers" in window:
        return "proto field ineligible_tiers"
    if b"ineligible_reason" in window or b"inexigible_reason" in window:
        return "proto field ineligible_reason"
    return "string literal"


# ----------------------------- действия (macOS) -----------------------------
def have_codesign():
    return shutil.which("codesign") is not None


def resign(path, log):
    if not have_codesign():
        log("ВНИМАНИЕ: codesign не найден — переподпись пропущена. На macOS подпишите вручную:")
        log("  codesign --remove-signature \"%s\"" % path)
        log("  codesign --force --sign - \"%s\"" % path)
        return False
    subprocess.run(["codesign", "--remove-signature", path],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    r = subprocess.run(["codesign", "--force", "--sign", "-", path],
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if r.returncode != 0:
        log("codesign завершился с ошибкой: " + r.stdout.decode("utf8", "replace").strip())
        return False
    log("Переподписано ad-hoc (codesign --force --sign -).")
    if shutil.which("xattr"):
        subprocess.run(["xattr", "-d", "com.apple.quarantine", path],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return True


def verify_signature(path, log):
    if not have_codesign():
        return
    r = subprocess.run(["codesign", "-v", "--verbose=2", path],
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    msg = r.stdout.decode("utf8", "replace").strip()
    if r.returncode == 0:
        log("Проверка подписи: OK")
    else:
        log("Проверка подписи (ad-hoc, предупреждения допустимы): " + msg)


ANTIGRAVITY_PROCS = ["language_server", "Antigravity", "antigravity"]


def running_processes():
    if not shutil.which("pgrep"):
        return []
    found = []
    for name in ANTIGRAVITY_PROCS:
        r = subprocess.run(["pgrep", "-f", name], stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL)
        if r.returncode == 0 and r.stdout.strip():
            found.append(name)
    return found


def kill_processes(log):
    if not shutil.which("pkill"):
        log("pkill не найден — закройте Antigravity вручную.")
        return
    for name in ANTIGRAVITY_PROCS:
        subprocess.run(["pkill", "-f", name], stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)
    log("Отправлен сигнал завершения процессам Antigravity/language_server.")


# ------------------------------- верхний уровень ----------------------------
def find_default():
    for p in STD_PATHS:
        if os.path.isfile(p):
            return p
    return None


def load_binary(path):
    with open(path, "rb") as f:
        data = f.read()
    # Проверка, что это arm64 Mach-O (или fat с arm64) — защита от чужого файла.
    try:
        macho = MachO(data)
    except ValueError as e:
        raise ValueError("файл не похож на arm64 Mach-O language_server: %s" % e)
    return data, macho


def cmd_check(path):
    data, macho = load_binary(path)
    st, n_from, n_to = read_state(data)
    print("Файл     : %s" % path)
    print("Формат   : Mach-O arm64, %d сегментов, code_sig=%s" % (
        len(macho.segments), "да" if macho.code_sig else "нет"))
    print("Замена   : %r  ->  %r" % (FIELD_FROM.decode(), FIELD_TO.decode()))
    print("Вхождений %s : %d" % (FIELD_FROM.decode(), n_from))
    print("Вхождений %s : %d" % (FIELD_TO.decode(), n_to))
    needle = FIELD_FROM if n_from else FIELD_TO
    offs = find_offsets(data, needle) if (n_from or n_to) else []
    # показать ключевые (go-tag / tiers)
    key = [o for o in offs if b"protobuf:" in data[max(0, o - 80):o + 60]
           or b"_tiers" in data[o:o + 20] or b",oneof" in data[o:o + 40]]
    if key:
        print("Ключевые места (теги / tiers):")
        for o in key[:12]:
            print("  off 0x%X  [%s]  ...%s..." % (
                o, classify_hit(data, o),
                "".join(chr(c) if 32 <= c < 127 else "."
                        for c in data[max(0, o - 10):o + 28])))
    label = {"patched": "ПРОПАТЧЕНО (поле переименовано)",
             "stock": "оригинал (не пропатчено)",
             "unknown": "неизвестно (есть и старые, и новые строки)"}[st]
    print("Состояние: %s" % label)
    print("")
    print("Напоминание: без маршрута этих хостов через VPN в допущенном регионе")
    print("боевые запросы к моделям сервер всё равно отклонит:")
    for h in GATE_HOSTS:
        print("  - %s" % h)
    return 0 if st in ("patched", "stock") else 1


def cmd_patch(path, do_kill):
    log = print
    data, _macho = load_binary(path)
    st, n_from, n_to = read_state(data)
    if st == "patched":
        log("Уже пропатчено (%d вхождений %r) — делать нечего." % (n_to, FIELD_TO.decode()))
        return 0
    if st != "stock":
        log("Неожиданное состояние (ineligible=%d, inexigible=%d). Из осторожности ничего не пишу."
            % (n_from, n_to))
        return 1
    if n_from == 0:
        log("Сигнатура %r не найдена — неизвестная сборка." % FIELD_FROM.decode())
        return 1

    procs = running_processes()
    if procs:
        if do_kill:
            kill_processes(log)
        else:
            log("Antigravity запущен (%s). Закройте приложение или запустите с --kill."
                % ", ".join(procs))
            return 1

    bak = path + BACKUP_EXT
    if not os.path.exists(bak):
        shutil.copy2(path, bak)
        log("Резервная копия: %s" % bak)
    else:
        log("Резервная копия уже есть: %s (не трогаю)" % bak)

    buf = bytearray(data)
    expected_offs = find_offsets(data, FIELD_FROM)
    replaced = replace_all(buf, FIELD_FROM, FIELD_TO)
    if replaced != len(expected_offs) or replaced == 0:
        log("Внутренняя ошибка замены (replaced=%d, expected=%d)." % (replaced, len(expected_offs)))
        return 1
    if len(buf) != len(data):
        log("Размер файла изменился — отказ.")
        return 1
    if count_occurrences(bytes(buf), FIELD_FROM) != 0:
        log("После замены остались вхождения %r — отказ." % FIELD_FROM.decode())
        return 1

    # Запись
    with open(path, "wb") as f:
        f.write(buf)
        f.flush()
        os.fsync(f.fileno())

    # Сверка с .bak: отличаться должны только байты внутри окон замены
    with open(path, "rb") as f:
        newd = f.read()
    with open(bak, "rb") as f:
        bakd = f.read()
    if len(newd) != len(bakd):
        log("Размер после записи не совпал — возвращаю оригинал из .bak")
        shutil.copy2(bak, path)
        return 1
    diffs = [i for i in range(len(newd)) if newd[i] != bakd[i]]
    # Каждая замена меняет ровно те позиции, где from[i]!=to[i] (у нас — индекс 3: l->x)
    delta_idx = [i for i, (a, b) in enumerate(zip(FIELD_FROM, FIELD_TO)) if a != b]
    allowed = set()
    for o in expected_offs:
        for di in delta_idx:
            allowed.add(o + di)
    ok = diffs and set(diffs) == allowed
    if not ok:
        log("Проверка после записи НЕ прошла (изменено %d байт, ожидалось %d) — откат из .bak"
            % (len(diffs), len(allowed)))
        shutil.copy2(bak, path)
        return 1

    log("Пропатчено: %d вхождений %r -> %r (изменено %d байт, размер тот же: %d)"
        % (replaced, FIELD_FROM.decode(), FIELD_TO.decode(), len(diffs), len(newd)))
    log("Примеры смещений: " + ", ".join("0x%X" % o for o in expected_offs[:8])
        + (" ..." if len(expected_offs) > 8 else ""))

    resign(path, log)
    verify_signature(path, log)
    log("")
    log("Готово. Перезапустите Antigravity.")
    log("БЕЗ VPN/прокси на эти хосты модели всё равно могут отвечать ошибкой локации:")
    for h in GATE_HOSTS:
        log("  - %s" % h)
    return 0


def cmd_restore(path):
    bak = path + BACKUP_EXT
    if not os.path.exists(bak):
        print("Резервная копия не найдена: %s" % bak)
        return 1
    shutil.copy2(bak, path)
    print("Восстановлен оригинал из %s (с исходной подписью)." % bak)
    return 0


USAGE = """Использование:
  agpatch.py                  найти language_server и пропатчить
  agpatch.py <путь>           пропатчить указанный файл
  agpatch.py --check  [путь]  показать состояние, ничего не писать
  agpatch.py --restore [путь] вернуть оригинал из <файл>.bak
  agpatch.py --kill  [путь]   закрыть Antigravity перед записью и пропатчить

Патч: переименование protobuf-поля ineligible -> inexigible (длина та же).
Сеть: отдельно заверните cloudcode-pa / daily-cloudcode-pa / aicode.googleapis.com
      через VPN в допущенном регионе — иначе модели отклонит сервер."""


def main(argv):
    mode = "patch"
    do_kill = False
    path = None
    for a in argv[1:]:
        if a in ("--check", "-c"):
            mode = "check"
        elif a in ("--restore", "-r"):
            mode = "restore"
        elif a == "--kill":
            do_kill = True
        elif a in ("--help", "-h"):
            print(USAGE)
            return 0
        elif a.startswith("-"):
            print(USAGE)
            return 2
        else:
            path = a
    if path is None:
        path = find_default()
        if path is None:
            print("Не нашёл language_server в стандартных папках. Укажите путь явно.")
            print(USAGE)
            return 2
    if not os.path.isfile(path):
        print("Файл не найден: %s" % path)
        return 1
    try:
        if mode == "check":
            return cmd_check(path)
        if mode == "restore":
            return cmd_restore(path)
        return cmd_patch(path, do_kill)
    except Exception as e:
        print("Ошибка: %s" % e)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
