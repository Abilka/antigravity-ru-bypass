@echo off
rem Build AgPatch-GUI.exe with .NET Framework 4.x csc (ships with Windows).
setlocal
set CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe
if not exist "%CSC%" set CSC=%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe
if not exist "%CSC%" (
    echo csc.exe not found
    exit /b 1
)
"%CSC%" /nologo /optimize+ /warn:4 /codepage:65001 /target:winexe /win32manifest:"%~dp0app.manifest" /r:System.Windows.Forms.dll /r:System.Drawing.dll /out:"%~dp0AgPatch-GUI.exe" "%~dp0AgPatchCore.cs" "%~dp0AgPatchGui.cs"
if errorlevel 1 exit /b 1
echo Built: %~dp0AgPatch-GUI.exe
