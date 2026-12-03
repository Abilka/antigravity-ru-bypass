@echo off
rem Build console AgPatch-CLI.exe (optional; GUI is the main deliverable).
setlocal
set CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe
if not exist "%CSC%" set CSC=%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe
if not exist "%CSC%" (
    echo csc.exe not found
    exit /b 1
)
"%CSC%" /nologo /optimize+ /warn:4 /codepage:65001 /target:exe /out:"%~dp0AgPatch-CLI.exe" "%~dp0AgPatchCore.cs" "%~dp0AgPatchCli.cs"
if errorlevel 1 exit /b 1
echo Built: %~dp0AgPatch-CLI.exe
