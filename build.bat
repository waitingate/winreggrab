@echo off
rem Builds winreggrab.exe. Set GCC_DIR if MinGW-w64 is somewhere else.
setlocal
if not defined GCC_DIR set "GCC_DIR=%LOCALAPPDATA%\Programs\mingw64\bin"
set "PATH=%GCC_DIR%;%PATH%"
cd /d "%~dp0"
g++ -std=c++17 -O2 -s -municode -static -Wall -Wextra -Wpedantic -Werror -o winreggrab.exe winreggrab.cpp -ladvapi32 -luser32
if errorlevel 1 exit /b 1
echo Built winreggrab.exe
