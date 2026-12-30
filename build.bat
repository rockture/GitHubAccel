@echo off
setlocal
cd /d "%~dp0src"

where cl >nul 2>nul
if errorlevel 1 (
  set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
  if exist "%VSWHERE%" (
    for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSINSTALL=%%i"
  )
  if defined VSINSTALL call "%VSINSTALL%\VC\Auxiliary\Build\vcvars64.bat"
)

where cl >nul 2>nul
if errorlevel 1 (
  echo [ERROR] MSVC cl.exe not found. Run this script from a "x64 Native Tools Command Prompt".
  exit /b 1
)

if not exist app.ico certutil -decode app.ico.b64 app.ico >nul || exit /b 1
rc /nologo /c65001 /fo Resource.res Resource.rc || exit /b 1
cl /nologo /MT /O2 /std:c++20 /EHsc /utf-8 /DUNICODE /D_UNICODE /Fe:GitHubAccel.exe main.cpp Resource.res ^
   /link /SUBSYSTEM:WINDOWS user32.lib gdi32.lib advapi32.lib shell32.lib ole32.lib ^
   winhttp.lib ws2_32.lib iphlpapi.lib comctl32.lib uxtheme.lib dwmapi.lib
if errorlevel 1 exit /b 1
echo Built: %CD%\GitHubAccel.exe
