@echo off
rem Build Hunt-Persistence.exe with the C# compiler that ships with Windows (.NET Framework 4.x)
cd /d "%~dp0"
set CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe
if not exist "%CSC%" set CSC=%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe
"%CSC%" /nologo /target:winexe /platform:x64 /optimize+ /codepage:65001 /win32manifest:app.manifest /win32icon:app.ico /out:Hunt-Persistence.exe /r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll /r:System.Management.dll /r:System.ServiceProcess.dll /r:System.Xml.dll src\*.cs
if errorlevel 1 (echo BUILD FAILED & pause & exit /b 1)
echo Built Hunt-Persistence.exe
