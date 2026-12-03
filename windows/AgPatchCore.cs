// AgPatchCore — движок патчера language_server.exe (Google Antigravity, Windows x64).
// Используется GUI (AgPatchGui.cs) и CLI (AgPatchCli.cs).
//
// Что правится: одна проверка в
//   ...auth_client/authclient.(*PersonalAuthValidator).Validate
//
//   80 78 08 00 74 xx   cmp byte ptr [rax+8], 0   ; je ...     (оригинал)
//   C6 40 08 01 90 90   mov byte ptr [rax+8], 1   ; nop ; nop  (после патча)
//
// Место ищется через Go pclntab (имя функции) или по байтовой сигнатуре.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace AgPatch
{
    // Чтение little-endian чисел и поиск байтовых шаблонов.
    static class Bytes
    {
        internal static uint U32(byte[] d, int o)
        {
            return (uint)(d[o] | d[o + 1] << 8 | d[o + 2] << 16 | d[o + 3] << 24);
        }

        internal static ulong U64(byte[] d, int o)
        {
            return U32(d, o) | ((ulong)U32(d, o + 4) << 32);
        }

        internal static ushort U16(byte[] d, int o)
        {
            return (ushort)(d[o] | d[o + 1] << 8);
        }

        internal static int I32(byte[] d, int o)
        {
            return (int)U32(d, o);
        }

        internal static bool Match(byte[] d, int off, byte[] pat)
        {
            if (off < 0 || off + pat.Length > d.Length)
                return false;
            for (int i = 0; i < pat.Length; i++)
                if (d[off + i] != pat[i])
                    return false;
            return true;
        }

        internal static string Hex(byte[] d, int off, int n)
        {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < n; i++)
            {
                if (i > 0) sb.Append(' ');
                sb.Append(d[off + i].ToString("X2"));
            }
            return sb.ToString();
        }

        // Все вхождения pat в [from, to); any[i] == true — любой байт (null — без маски).
        internal static List<int> FindAll(byte[] d, byte[] pat, bool[] any, int from, int to)
        {
            List<int> res = new List<int>();
            int last = to - pat.Length;
            int i = from - 1;
            while (i < last)
            {
                i = Array.IndexOf(d, pat[0], i + 1, last - i);
                if (i < 0)
                    break;
                int k = 1;
                while (k < pat.Length && (d[i + k] == pat[k] || (any != null && any[k])))
                    k++;
                if (k == pat.Length)
                    res.Add(i);
            }
            return res;
        }

        // Первое вхождение pat в [from, to) или -1.
        internal static int First(byte[] d, byte[] pat, int from, int to)
        {
            int last = to - pat.Length;
            int i = from - 1;
            while (i < last)
            {
                i = Array.IndexOf(d, pat[0], i + 1, last - i);
                if (i < 0)
                    break;
                if (Match(d, i, pat))
                    return i;
            }
            return -1;
        }

        internal static void ReadFull(Stream s, byte[] buf)
        {
            int done = 0;
            while (done < buf.Length)
            {
                int n = s.Read(buf, done, buf.Length - done);
                if (n <= 0)
                    throw new EndOfStreamException();
                done += n;
            }
        }
    }

    // Место патча: смещение в файле и адрес в памяти.
    sealed class Site
    {
        public int Offset;
        public uint Rva;
        public bool ByName;
    }

    // Минимальный разбор PE32+ (x64).
    sealed class PeFile
    {
        public readonly byte[] Data;
        public readonly ulong ImageBase;
        public readonly List<Section> Sections = new List<Section>();
        public readonly HashSet<uint> FuncStarts = new HashSet<uint>();   // начала функций из .pdata

        public sealed class Section
        {
            public string Name;
            public uint Va, VSize, RawPtr, RawSize;
        }

        public PeFile(string path)
        {
            Data = File.ReadAllBytes(path);
            if (Data.Length < 0x40 || Data[0] != (byte)'M' || Data[1] != (byte)'Z')
                throw new InvalidDataException("это не исполняемый файл (нет заголовка MZ)");
            int pe = (int)Bytes.U32(Data, 0x3C);
            if (pe <= 0 || pe + 0x108 > Data.Length || Bytes.U32(Data, pe) != 0x00004550)
                throw new InvalidDataException("это не PE-файл");
            if (Bytes.U16(Data, pe + 4) != 0x8664)
                throw new InvalidDataException("нужна сборка x64");
            int nsec = Bytes.U16(Data, pe + 6);
            int optSize = Bytes.U16(Data, pe + 20);
            int opt = pe + 24;
            if (Bytes.U16(Data, opt) != 0x20B)
                throw new InvalidDataException("нужен PE32+");
            if (opt + optSize + nsec * 40 > Data.Length)
                throw new InvalidDataException("таблица секций обрезана");
            ImageBase = Bytes.U64(Data, opt + 24);
            int nDirs = (int)Bytes.U32(Data, opt + 108);
            for (int i = 0; i < nsec; i++)
            {
                int sh = opt + optSize + i * 40;
                Section s = new Section();
                s.Name = Encoding.ASCII.GetString(Data, sh, 8).TrimEnd('\0');
                s.VSize = Bytes.U32(Data, sh + 8);
                s.Va = Bytes.U32(Data, sh + 12);
                s.RawSize = Bytes.U32(Data, sh + 16);
                s.RawPtr = Bytes.U32(Data, sh + 20);
                Sections.Add(s);
            }
            if (nDirs > 3)
            {
                uint rva = Bytes.U32(Data, opt + 112 + 3 * 8), size = Bytes.U32(Data, opt + 112 + 3 * 8 + 4);
                int off = RvaToOffset(rva);
                if (off >= 0)
                    for (long o = off; o + 12 <= (long)off + size && o + 12 <= Data.Length; o += 12)
                    {
                        uint begin = Bytes.U32(Data, (int)o);
                        if (begin != 0)
                            FuncStarts.Add(begin);
                    }
            }
        }

        public int RvaToOffset(uint rva)
        {
            foreach (Section s in Sections)
                if (rva >= s.Va && rva - s.Va < s.RawSize)
                    return (int)((long)s.RawPtr + (rva - s.Va));
            return -1;
        }

        public uint OffsetToRva(int off)
        {
            foreach (Section s in Sections)
                if (off >= s.RawPtr && off < (long)s.RawPtr + s.RawSize)
                    return s.Va + (uint)(off - s.RawPtr);
            return 0;
        }

        public Section Text
        {
            get { return Sections.Find(delegate(Section s) { return s.Name == ".text"; }); }
        }
    }

    // Таблица функций Go (runtime.pclntab): имена и точки входа.
    sealed class GoPcln
    {
        readonly byte[] d;
        readonly int funcTab;     // файловый офсет таблицы entryoff/funcoff
        readonly int names;       // файловый офсет таблицы имён
        readonly uint nfunc;
        readonly uint pclnOff;
        readonly uint textBase;   // RVA начала Go-кода

        public int Count
        {
            get { return (int)nfunc; }
        }

        public static GoPcln Load(PeFile pe)
        {
            byte[][] magics =
            {
                new byte[] { 0xF1, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x01, 0x08 },   // Go 1.20+
                new byte[] { 0xFA, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x01, 0x08 },   // Go 1.18–1.19
            };
            foreach (byte[] magic in magics)
                foreach (int at in Bytes.FindAll(pe.Data, magic, null, 0, pe.Data.Length))
                {
                    GoPcln p = TryParse(pe, at);
                    if (p != null)
                        return p;
                }
            return null;
        }

        static GoPcln TryParse(PeFile pe, int at)
        {
            byte[] d = pe.Data;
            if (at + 72 > d.Length)
                return null;
            // pcHeader: magic, pad, minLC, ptrSize, nfunc, nfiles, textStart, funcnameOffset,
            // cuOffset, filetabOffset, pctabOffset, pclnOffset
            ulong nfunc = Bytes.U64(d, at + 8);
            ulong textStart = Bytes.U64(d, at + 24);
            ulong nameOff = Bytes.U64(d, at + 32);
            ulong cuOff = Bytes.U64(d, at + 40);
            ulong pclnOff = Bytes.U64(d, at + 64);
            if (nfunc == 0 || nfunc > 5000000 || nameOff > 0x10000000 || cuOff > 0x8000000 ||
                pclnOff < (nfunc + 1) * 8 || pclnOff > 0x8000000)
                return null;
            long tab = (long)at + (long)pclnOff;
            if (tab + ((long)nfunc + 1) * 8 > d.Length || (long)at + (long)cuOff > d.Length)
                return null;
            PeFile.Section text = pe.Text;
            if (text == null)
                return null;

            // Смещения записей идут от начала Go-кода. В заголовке оно бывает не проставлено (0),
            // тогда берём начало .text и проверяем по .pdata (у мелких функций её нет, поэтому
            // достаточно совпадения по большинству).
            List<uint> bases = new List<uint>();
            if (textStart >= pe.ImageBase && textStart < pe.ImageBase + 0x10000000UL)
                bases.Add((uint)(textStart - pe.ImageBase));
            bases.Add(text.Va);
            uint base_ = 0;
            bool found = false;
            int sample = (int)Math.Min(nfunc, 4000);
            foreach (uint b in bases)
            {
                int hits = 0;
                for (int i = 0; i < sample; i++)
                    if (pe.FuncStarts.Contains(b + Bytes.U32(d, (int)tab + i * 8)))
                        hits++;
                if (hits * 10 >= sample * 4)
                {
                    base_ = b;
                    found = true;
                    break;
                }
            }
            if (!found)
                return null;
            return new GoPcln(d, (int)tab, at + (int)nameOff, (uint)nfunc, (uint)pclnOff, base_);
        }

        GoPcln(byte[] data, int funcTab_, int names_, uint nfunc_, uint pclnOff_, uint textBase_)
        {
            d = data;
            funcTab = funcTab_;
            names = names_;
            nfunc = nfunc_;
            pclnOff = pclnOff_;
            textBase = textBase_;
        }

        // Файловый офсет структуры _func функции i.
        int FuncInfo(int i)
        {
            uint fo = Bytes.U32(d, funcTab + i * 8 + 4);
            if (fo < (nfunc + 1) * 8 || fo >= pclnOff)
                return -1;
            return (int)((long)funcTab + fo);
        }

        public int IndexOf(string name)
        {
            byte[] want = Encoding.UTF8.GetBytes(name);
            for (int i = 0; i < nfunc; i++)
            {
                int fi = FuncInfo(i);
                if (fi < 0 || fi + 8 > d.Length)
                    continue;
                int np = names + (int)Bytes.U32(d, fi + 4);   // nameOff
                if (np < 0 || np + want.Length >= d.Length || d[np] != want[0])
                    continue;
                int k = 1;
                while (k < want.Length && d[np + k] == want[k])
                    k++;
                if (k == want.Length && d[np + k] == 0)
                    return i;
            }
            return -1;
        }

        public uint EntryRva(int i)
        {
            return textBase + Bytes.U32(d, funcTab + i * 8);
        }
    }

    /// <summary>Статус файла после Locate.</summary>
    public enum FileStatus
    {
        Missing,
        UnknownBuild,
        Stock,
        Patched,
        UnexpectedBytes,
        Error
    }

    public sealed class InspectResult
    {
        public FileStatus Status;
        public string Path;
        public string Message;
        public long Size;
        public string Sha256;
        public string GoVersion;
        public string SiteInfo;
        public bool ByName;
        public int Offset;
        public bool HasBackup;
        public string BackupPath;
    }

    public static class Engine
    {
        /// <summary>Куда писать сообщения. По умолчанию — Console.</summary>
        public static Action<string> LogSink;

        static void Log(string msg)
        {
            if (LogSink != null) LogSink(msg);
            else System.Console.WriteLine(msg);
        }

        const string TargetFunc =
            "google3/third_party/jetski/language_server/auth_client/authclient.(*PersonalAuthValidator).Validate";
        const string CalleeFunc =
            "google3/third_party/jetski/language_server/auth_client/authclient.ValidateAndOnboardAccount";
        const string BackupExt = ".bak";

        // cmp byte ptr [rax+8], 0 ; je rel8      (последний байт — смещение перехода, любое)
        static readonly byte[] StockCmp = { 0x80, 0x78, 0x08, 0x00, 0x74 };
        // mov byte ptr [rax+8], 1 ; nop ; nop
        static readonly byte[] Patched = { 0xC6, 0x40, 0x08, 0x01, 0x90, 0x90 };

        // Запасной вариант на случай, если pclntab не разобрался: контекст места патча
        // (?? — любой байт).
        //   test rbx,rbx ; jne … ; <место патча> ; mov rdx,[rsp+..] ; mov [rax+0x60],rdx ;
        //   mov rdx,[rsp+..] ; mov [rax+0x68],rdx
        const string FallbackStockPat =
            "48 85 DB 75 ?? 80 78 08 00 74 ?? 48 8B 54 24 ?? 48 89 50 60 48 8B 54 24 ?? 48 89 50 68";
        const string FallbackPatchedPat =
            "48 85 DB 75 ?? C6 40 08 01 90 90 48 8B 54 24 ?? 48 89 50 60 48 8B 54 24 ?? 48 89 50 68";
        static readonly byte[] FallbackStock, FallbackPatched;
        static readonly bool[] FallbackAny;

        static Engine()
        {
            bool[] any;
            FallbackStock = ParsePattern(FallbackStockPat, out FallbackAny);
            FallbackPatched = ParsePattern(FallbackPatchedPat, out any);
        }

        static byte[] ParsePattern(string text, out bool[] any)
        {
            string[] parts = text.Split(' ');
            byte[] pat = new byte[parts.Length];
            any = new bool[parts.Length];
            for (int i = 0; i < parts.Length; i++)
            {
                any[i] = parts[i] == "??";
                pat[i] = any[i] ? (byte)0 : byte.Parse(parts[i], NumberStyles.HexNumber);
            }
            return pat;
        }

        /// <summary>CLI-вход (для AgPatchCli). Возврат: 0 ок, 1 ошибка, 2 аргументы.</summary>
        public static int RunCli(string[] args)
        {
            try { Console.OutputEncoding = new UTF8Encoding(false); } catch { }
            Stopwatch clock = Stopwatch.StartNew();

            bool check = false, restore = false, kill = false;
            string path = null;
            foreach (string a in args)
            {
                if (a == "--check") check = true;
                else if (a == "--restore") restore = true;
                else if (a == "--kill") kill = true;
                else if (a == "-h" || a == "--help" || a == "/?") { PrintUsage(); return 0; }
                else if (a.StartsWith("-", StringComparison.Ordinal))
                {
                    Log("Неизвестный параметр: " + a);
                    PrintUsage();
                    return 2;
                }
                else if (path == null) path = a;
                else { Log("Лишний аргумент: " + a); PrintUsage(); return 2; }
            }

            if (path == null)
            {
                path = FindDefault();
                if (path == null)
                {
                    Log("language_server.exe не найден в стандартных папках Antigravity.");
                    Log("Вставьте полный путь к файлу и нажмите Enter (пустая строка — выход).");
                    Log("Как найти: правый клик по ярлыку Antigravity — «Расположение файла»,");
                    Log("затем зайти в resources\\bin.");
                    Console.Write("Путь: ");
                    path = Console.ReadLine();
                    path = path == null ? null : path.Trim().Trim('"');
                    if (string.IsNullOrEmpty(path))
                        return 1;
                }
                else
                    Log("Путь не задан — беру стандартный.");
            }
            if (!File.Exists(path))
            {
                Log("Файл не найден: " + path);
                return 1;
            }
            path = Path.GetFullPath(path);
            if (restore)
                return Restore(path, kill);

            InspectResult info = Inspect(path, true);
            if (info.Status == FileStatus.Missing || info.Status == FileStatus.Error)
                return 1;
            if (info.Status == FileStatus.UnknownBuild || info.Status == FileStatus.UnexpectedBytes)
                return 1;
            if (check)
                return (info.Status == FileStatus.Patched || info.Status == FileStatus.Stock) ? 0 : 1;
            if (info.Status == FileStatus.Patched)
            {
                Log("Ничего делать не нужно.");
                return 0;
            }
            return ApplyPatch(path, kill, clock);
        }

        /// <summary>Найти language_server.exe в стандартных папках.</summary>
        public static string FindDefault()
        {
            string[] roots =
            {
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs"),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            };
            foreach (string root in roots)
            {
                if (string.IsNullOrEmpty(root))
                    continue;
                string candidate = Path.Combine(root, @"antigravity\resources\bin\language_server.exe");
                if (File.Exists(candidate))
                    return candidate;
            }
            return null;
        }

        /// <summary>Проверить файл без записи. writeLog=true — печатать детали.</summary>
        public static InspectResult Inspect(string path, bool writeLog)
        {
            InspectResult r = new InspectResult();
            r.Path = path;
            r.BackupPath = path + BackupExt;
            r.HasBackup = File.Exists(r.BackupPath);
            if (string.IsNullOrEmpty(path) || !File.Exists(path))
            {
                r.Status = FileStatus.Missing;
                r.Message = "Файл не найден";
                if (writeLog) Log("Файл не найден: " + path);
                return r;
            }
            path = Path.GetFullPath(path);
            r.Path = path;
            r.BackupPath = path + BackupExt;
            r.HasBackup = File.Exists(r.BackupPath);

            PeFile pe;
            try { pe = new PeFile(path); }
            catch (Exception e)
            {
                r.Status = FileStatus.Error;
                r.Message = e.Message;
                if (writeLog) Log("Ошибка: " + e.Message);
                return r;
            }

            Site site = Locate(pe);
            r.Size = pe.Data.Length;
            r.Sha256 = Sha256(pe.Data);
            r.GoVersion = GoVersion(pe.Data) ?? "?";
            if (site == null)
            {
                r.Status = FileStatus.UnknownBuild;
                r.Message = "Место патча не найдено: неизвестная сборка";
                if (writeLog)
                {
                    Log("Файл     : " + path);
                    Log("Место патча не найдено: это неизвестная сборка, патчить нельзя.");
                }
                return r;
            }

            bool isPatched = Bytes.Match(pe.Data, site.Offset, Patched);
            bool isStock = Bytes.Match(pe.Data, site.Offset, StockCmp);
            r.Offset = site.Offset;
            r.ByName = site.ByName;
            r.SiteInfo = "offset 0x" + site.Offset.ToString("X") + ", VA 0x" + (pe.ImageBase + site.Rva).ToString("X");
            if (isPatched) { r.Status = FileStatus.Patched; r.Message = "пропатчено"; }
            else if (isStock) { r.Status = FileStatus.Stock; r.Message = "оригинал (не пропатчено)"; }
            else { r.Status = FileStatus.UnexpectedBytes; r.Message = "неизвестные байты в месте патча"; }

            if (writeLog)
            {
                Log("Файл     : " + path);
                Log("Размер   : " + pe.Data.Length);
                Log("SHA256   : " + r.Sha256);
                Log("Go       : " + r.GoVersion);
                Log("Функция  : " + TargetFunc + (site.ByName ? "" : "   (найдено по сигнатуре, pclntab не использован)"));
                Log("Место    : " + r.SiteInfo);
                Log("Байты    : " + Bytes.Hex(pe.Data, site.Offset, Patched.Length));
                Log("Состояние: " + r.Message);
                Log("Резервная копия: " + (r.HasBackup ? r.BackupPath : "нет"));
            }
            return r;
        }

        /// <summary>Пропатчить stock-файл. kill=true — закрыть процессы Antigravity.</summary>
        public static int ApplyPatch(string path, bool kill)
        {
            return ApplyPatch(path, kill, Stopwatch.StartNew());
        }

        public static int ApplyPatch(string path, bool kill, Stopwatch clock)
        {
            if (!File.Exists(path))
            {
                Log("Файл не найден: " + path);
                return 1;
            }
            path = Path.GetFullPath(path);
            PeFile pe;
            try { pe = new PeFile(path); }
            catch (Exception e) { Log("Ошибка: " + e.Message); return 1; }
            Site site = Locate(pe);
            if (site == null)
            {
                Log("Место патча не найдено: это неизвестная сборка, патчить нельзя.");
                return 1;
            }
            if (Bytes.Match(pe.Data, site.Offset, Patched))
            {
                Log("Ничего делать не нужно — уже пропатчено.");
                return 0;
            }
            if (!Bytes.Match(pe.Data, site.Offset, StockCmp))
            {
                Log("Останавливаюсь: байты не совпадают с ожидаемым оригиналом.");
                return 1;
            }
            return Patch(path, site, kill, clock);
        }

        static Site Locate(PeFile pe)
        {
            Site s = LocateByName(pe);
            if (s != null)
                return s;
            return LocateBySignature(pe);
        }

        // Функция по имени -> её диапазон -> единственный cmp/je (или уже патч) внутри него.
        static Site LocateByName(PeFile pe)
        {
            GoPcln p = GoPcln.Load(pe);
            if (p == null)
                return null;
            int fi = p.IndexOf(TargetFunc), ci = p.IndexOf(CalleeFunc);
            if (fi < 0 || ci < 0 || fi + 1 >= p.Count)
                return null;
            uint entry = p.EntryRva(fi), next = p.EntryRva(fi + 1), callee = p.EntryRva(ci);
            int from = pe.RvaToOffset(entry), to = pe.RvaToOffset(next);
            if (from < 0 || to <= from)
                return null;

            // Страховка от полного совпадения имени с чужой функцией: Validate вызывает
            // ValidateAndOnboardAccount, и этот call должен быть в её диапазоне.
            bool calls = false;
            for (int i = from; i + 5 <= to; i++)
            {
                if (pe.Data[i] != 0xE8) continue;
                long t = (long)entry + (i - from) + 5 + Bytes.I32(pe.Data, i + 1);
                if (t == callee) { calls = true; break; }
            }
            if (!calls)
                return null;

            List<int> found = new List<int>();
            foreach (int at in Bytes.FindAll(pe.Data, StockCmp, null, from, to))
            {
                // je должен уходить вперёд и оставаться внутри функции (на хвост «вернуть resp»)
                long rva = (long)entry + (at - from);
                long target = rva + Patched.Length + (sbyte)pe.Data[at + StockCmp.Length];
                if (target > rva && target < next)
                    found.Add(at);
            }
            foreach (int at in Bytes.FindAll(pe.Data, Patched, null, from, to))
                found.Add(at);
            if (found.Count != 1)
                return null;
            return new Site { Offset = found[0], Rva = pe.OffsetToRva(found[0]), ByName = true };
        }

        static Site LocateBySignature(PeFile pe)
        {
            List<int> hits = Bytes.FindAll(pe.Data, FallbackStock, FallbackAny, 0, pe.Data.Length);
            hits.AddRange(Bytes.FindAll(pe.Data, FallbackPatched, FallbackAny, 0, pe.Data.Length));
            if (hits.Count != 1)
                return null;
            int at = hits[0] + 5;
            return new Site { Offset = at, Rva = pe.OffsetToRva(at), ByName = false };
        }

        // ---- действия -----------------------------------------------------------

        static int Patch(string path, Site site, bool kill, Stopwatch clock)
        {
            string bak = path + BackupExt;
            string originalHash = Sha256File(path);
            if (!StopProcesses(path, kill))
                return 1;

            // Резервная копия — всегда точная копия текущего оригинала: после обновления
            // Antigravity старый .bak от другой версии заменяется.
            try
            {
                if (File.Exists(bak) && Sha256File(bak) != originalHash)
                {
                    string stamp = DateTime.Now.ToString("yyyyMMdd-HHmmss");
                    string rotated = bak + "." + stamp;
                    Log("Старый .bak от другой версии — сохраняю как " + Path.GetFileName(rotated) + ", делаю свежий.");
                    if (File.Exists(rotated))
                        File.Delete(rotated);
                    File.Move(bak, rotated);
                }
                if (!File.Exists(bak))
                    File.Copy(path, bak);
            }
            catch (UnauthorizedAccessException e)
            {
                Log("Нет права записи в папку (запустите от имени администратора): " + e.Message);
                return 1;
            }
            catch (IOException e)
            {
                Log("Не удалось создать резервную копию (файл занят?): " + e.Message);
                return 1;
            }
            if (Sha256File(bak) != originalHash)
            {
                Log("Резервная копия не совпала с оригиналом, останавливаюсь: " + bak);
                return 1;
            }
            Log("Резервная копия: " + bak);

            try
            {
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
                {
                    byte[] cur = new byte[Patched.Length];
                    fs.Seek(site.Offset, SeekOrigin.Begin);
                    Bytes.ReadFull(fs, cur);
                    if (!Bytes.Match(cur, 0, StockCmp))
                    {
                        Log("Файл изменился во время работы, останавливаюсь.");
                        return 1;
                    }
                    fs.Seek(site.Offset, SeekOrigin.Begin);
                    fs.Write(Patched, 0, Patched.Length);
                    fs.Flush(true);
                }
            }
            catch (IOException e)
            {
                Log("Не удалось записать (файл занят?): " + e.Message);
                return 1;
            }
            catch (UnauthorizedAccessException e)
            {
                Log("Нет права записи (запустите от администратора?): " + e.Message);
                return 1;
            }

            // Проверка: от резервной копии должны отличаться только байты места патча.
            long diffs;
            int first, last;
            DiffFiles(path, bak, out diffs, out first, out last);
            bool ok = diffs > 0 && first >= site.Offset && last < site.Offset + Patched.Length;
            if (!ok)
            {
                Log("Проверка после записи не прошла (отличается " + diffs + " байт" +
                    (first < 0 ? "" : ", первый 0x" + first.ToString("X")) + ") — возвращаю оригинал из .bak");
                try
                {
                    File.Copy(bak, path, true);
                }
                catch (Exception e)
                {
                    Log("Не удалось вернуть оригинал, скопируйте вручную: " + e.Message);
                }
                return 1;
            }
            Log("Пропатчено: offset 0x" + site.Offset.ToString("X") + " -> " + Bytes.Hex(Patched, 0, Patched.Length) +
                "  (отличается от оригинала " + diffs + " байт)");
            Log("Готово за " + clock.ElapsedMilliseconds + " мс.");
            return 0;
        }

        public static int Restore(string path, bool kill)
        {
            string bak = path + BackupExt;
            if (!File.Exists(bak))
            {
                Log("Резервной копии нет: " + bak);
                return 1;
            }
            PeFile pb;
            try { pb = new PeFile(bak); }
            catch (InvalidDataException e) { Log(".bak не читается: " + e.Message); return 1; }
            catch (IOException e) { Log(".bak не читается: " + e.Message); return 1; }
            Site site = Locate(pb);
            if (site == null || !Bytes.Match(pb.Data, site.Offset, StockCmp))
            {
                Log(".bak не похож на оригинальный файл — не восстанавливаю.");
                return 1;
            }
            if (!StopProcesses(path, kill))
                return 1;
            try
            {
                File.Copy(bak, path, true);
            }
            catch (UnauthorizedAccessException e)
            {
                Log("Нет права записи (запустите от имени администратора): " + e.Message);
                return 1;
            }
            catch (IOException e)
            {
                Log("Не удалось вернуть оригинал (файл занят?): " + e.Message);
                return 1;
            }
            bool ok = Sha256File(bak) == Sha256File(path);
            Log(ok ? "Оригинал возвращён из " + bak : "Не удалось вернуть оригинал из " + bak);
            return ok ? 0 : 1;
        }

        // Antigravity держит файл открытым, пока работает: перед записью его нужно закрыть.
        static bool StopProcesses(string path, bool kill)
        {
            string root = Path.GetDirectoryName(path);
            if (root.EndsWith(@"\resources\bin", StringComparison.OrdinalIgnoreCase))
                root = Path.GetDirectoryName(Path.GetDirectoryName(root));
            List<Process> running = Running(root);
            if (running.Count == 0)
                return true;
            Log("Запущены процессы Antigravity:");
            foreach (Process p in running)
                Log("  " + p.ProcessName + " (pid " + p.Id + ")");
            if (!kill)
            {
                foreach (Process p in running)
                    p.Dispose();
                Log("Закройте Antigravity и повторите (или добавьте --kill).");
                return false;
            }
            foreach (Process p in running)
            {
                try
                {
                    p.Kill();
                    p.WaitForExit(10000);
                    Log("  закрыт " + p.ProcessName + " (pid " + p.Id + ")");
                }
                catch (Exception e)
                {
                    Log("  не удалось закрыть pid " + p.Id + ": " + e.Message);
                }
                p.Dispose();
            }
            return Running(root).Count == 0;
        }

        static List<Process> Running(string root)
        {
            List<Process> res = new List<Process>();
            foreach (string name in new string[] { "language_server", "Antigravity" })
                foreach (Process p in Process.GetProcessesByName(name))
                {
                    string file = null;
                    try { file = p.MainModule.FileName; }
                    catch { }
                    // Чужие процессы с тем же именем не трогаем. Если путь узнать не удалось —
                    // считаем своими, чтобы не писать в занятый файл.
                    if (file == null || file.StartsWith(root, StringComparison.OrdinalIgnoreCase))
                        res.Add(p);
                    else
                        p.Dispose();
                }
            return res;
        }

        // Число отличающихся байт и первый/последний из них.
        static void DiffFiles(string a, string b, out long count, out int first, out int last)
        {
            count = 0;
            first = -1;
            last = -1;
            byte[] ba = new byte[1 << 22], bb = new byte[1 << 22];
            using (FileStream fa = File.OpenRead(a))
            using (FileStream fb = File.OpenRead(b))
            {
                long pos = 0;
                int na;
                while ((na = fa.Read(ba, 0, ba.Length)) > 0)
                {
                    int nb = 0;
                    while (nb < na)
                    {
                        int r = fb.Read(bb, nb, na - nb);
                        if (r <= 0)
                            break;
                        nb += r;
                    }
                    for (int i = 0; i < na; i++)
                    {
                        if (i >= nb || ba[i] != bb[i])
                        {
                            if (first < 0)
                                first = (int)(pos + i);
                            last = (int)(pos + i);
                            count++;
                        }
                    }
                    pos += na;
                }
                if (fb.Length > pos)
                {
                    count += fb.Length - pos;
                    if (first < 0)
                        first = (int)pos;
                    last = (int)(fb.Length - 1);
                }
            }
        }

        static string Sha256(byte[] data)
        {
            using (SHA256 h = SHA256.Create())
                return Hex(h.ComputeHash(data));
        }

        static string Sha256File(string path)
        {
            using (FileStream fs = File.OpenRead(path))
            using (SHA256 h = SHA256.Create())
                return Hex(h.ComputeHash(fs));
        }

        static string Hex(byte[] v)
        {
            StringBuilder sb = new StringBuilder();
            foreach (byte b in v)
                sb.Append(b.ToString("X2"));
            return sb.ToString();
        }

        // Версия Go из служебной записи сборки: "\xff Go buildinf:" + 2 байта + 16 байт
        // непроставленных указателей, затем строка версии с uvarint-длиной.
        static string GoVersion(byte[] d)
        {
            byte[] marker = { 0xFF, (byte)' ', (byte)'G', (byte)'o', (byte)' ', (byte)'b', (byte)'u', (byte)'i',
                              (byte)'l', (byte)'d', (byte)'i', (byte)'n', (byte)'f', (byte)':' };
            int at = Bytes.First(d, marker, 0, d.Length - 32);
            if (at < 0)
                return null;
            at += 32;
            long len = 0;
            for (int shift = 0; shift < 64 && at < d.Length; shift += 7)
            {
                byte b = d[at++];
                len |= (long)(b & 0x7F) << shift;
                if ((b & 0x80) == 0)
                    break;
            }
            if (len <= 0 || len > 4096 || at + len > d.Length)
                return null;
            return Encoding.ASCII.GetString(d, at, (int)len);
        }

        static void PrintUsage()
        {
            Log("Использование:");
            Log("  AgPatch-CLI.exe                   найти language_server.exe в стандартных папках установки");
            Log("                                (не нашёлся — спросит путь) и пропатчить");
            Log("  AgPatch-CLI.exe <путь>            пропатчить указанный файл");
            Log("  AgPatch-CLI.exe --check  [путь]   только показать состояние, ничего не писать");
            Log("  AgPatch-CLI.exe --restore [путь]  вернуть оригинал из language_server.exe.bak");
            Log("  AgPatch-CLI.exe --kill ...        закрыть запущенные процессы Antigravity перед записью");
        }
    }
}
