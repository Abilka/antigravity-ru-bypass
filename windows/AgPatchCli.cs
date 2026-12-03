// Тонкая CLI-обёртка над Engine. Сборка: build-cli.bat / build.sh --cli
using System;

namespace AgPatch
{
    static class CliEntry
    {
        [STAThread]
        static int Main(string[] args)
        {
            return Engine.RunCli(args);
        }
    }
}
