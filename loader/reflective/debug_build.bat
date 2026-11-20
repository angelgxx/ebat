@echo off
setlocal EnableDelayedExpansion

cd /d "%~dp0"

set "OUT_DIR=%CD%\builds\"
set "OUT=%OUT_DIR%\reflective.dll"
set "OBJ_DIR=object_dll"

if not exist "%OUT_DIR%" mkdir "%OUT_DIR%"
if not exist "%OBJ_DIR%" mkdir "%OBJ_DIR%"

echo ============================================
echo [*] Build Type: REFLECTIVE DLL (x64, Release, .rsrc + ReflectiveLoader)
echo [*] Output:      %OUT%
echo [*] Obj dir:     %OBJ_DIR%
echo ============================================

:: Автоматический поиск и инициализация окружения MSVC через vswhere / vcvarsall.bat
set "VCVARS="
for /f "usebackq tokens=*" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.X86.X64 -property installationPath`) do (
    set "VCVARS=%%i\VC\Auxiliary\Build\vcvarsall.bat"
)

if not defined VCVARS (
    if exist "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvarsall.bat" (
        set "VCVARS=C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvarsall.bat"
    ) else if exist "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvarsall.bat" (
        set "VCVARS=C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvarsall.bat"
    )
)

if not defined VCVARS (
    echo [-] Error: Visual Studio x64 environment not found!
    goto :error
)

echo [*] Initializing MSVC environment: "%VCVARS%"
call "%VCVARS%" amd64 >nul

:: Флаги компиляции для C++
set "CXXFLAGS=/c /O2 /MT /GS- /guard:cf- /std:c++17 /EHsc- /I. /I crt /I api_resolver /I sys /I crypto /I execute /I Utils"

:: ============================================
:: 1. MASM (Сисколлы)
:: ============================================
set "SYSCALL_OBJ="
if exist "sys\Syscalls.asm" (
    echo [*] MASM: sys\Syscalls.asm...
    ml64.exe /c /Fo"%OBJ_DIR%\syscall.obj" sys\Syscalls.asm
    if !errorlevel! neq 0 goto :error
    set "SYSCALL_OBJ=%OBJ_DIR%\syscall.obj"
) else (
    echo [!] sys\Syscalls.asm not found - skipping MASM
)

:: ===========================================
:: ============================================
:: 2. Компиляция ресурсов (.rc)
:: ============================================
set "RES_OBJ="
set "RES_DIR=build_shellcode"
set "RES_RC=%RES_DIR%\resources.rc"
if exist "%RES_RC%" (
    echo [*] RC: Compiling %RES_RC%...
    rc.exe -I "%RES_DIR%" /fo "%OBJ_DIR%\resources.res" "%RES_RC%"
    if !errorlevel! neq 0 goto :error
    set "RES_OBJ=%OBJ_DIR%\resources.res"
) else (
    echo [!] %RES_RC% not found - skipping resources
)
:: ============================================
:: 3. C++ Компиляция модулей
:: ============================================
echo [*] Compiling C++ files...

cl %CXXFLAGS% /Fo"%OBJ_DIR%\main.obj" ReflectiveDll.cpp
if !errorlevel! neq 0 goto :error

cl %CXXFLAGS% /Fo"%OBJ_DIR%\execute.obj" execute\execute.cpp
if !errorlevel! neq 0 goto :error

cl %CXXFLAGS% /Fo"%OBJ_DIR%\crypto.obj" crypto\crypto.cpp
if !errorlevel! neq 0 goto :error

cl %CXXFLAGS% /Fo"%OBJ_DIR%\resolver.obj" api_resolver\resolver.cpp
if !errorlevel! neq 0 goto :error

cl %CXXFLAGS% /Fo"%OBJ_DIR%\memory.obj" crt\memory.cpp
if !errorlevel! neq 0 goto :error

cl %CXXFLAGS% /Fo"%OBJ_DIR%\string.obj" crt\string.cpp
if !errorlevel! neq 0 goto :error

cl %CXXFLAGS% /Fo"%OBJ_DIR%\MyWstring.obj" crt\MyWstring.cpp
if !errorlevel! neq 0 goto :error

cl %CXXFLAGS% /Fo"%OBJ_DIR%\Syscalls_cpp.obj" sys\Syscalls.cpp
if !errorlevel! neq 0 goto :error

:: ============================================
:: 4. ReflectiveLoader.c (Спец. флаги для рефлексии)
:: ============================================
echo [*] Compiling ReflectiveLoader.c...

cl /c /O2 /GS- /GL- /guard:cf- /EHsc- /DWIN_X64 /DREFLECTIVEDLLINJECTION_CUSTOM_DLLMAIN /I. /I sys /Fo"%OBJ_DIR%\ReflectiveLoader.obj" ReflectiveLoader.c
if !errorlevel! neq 0 goto :error

:: ============================================
:: 5. Линковка в DLL
:: ============================================
echo [*] Linking DLL...

link /DLL /OUT:"%OUT%" /INCREMENTAL:NO /GUARD:NO /OPT:REF /OPT:ICF ^
    "%OBJ_DIR%\main.obj" ^
    "%OBJ_DIR%\ReflectiveLoader.obj" ^
    "%OBJ_DIR%\execute.obj" ^
    "%OBJ_DIR%\crypto.obj" ^
    "%OBJ_DIR%\resolver.obj" ^
    "%OBJ_DIR%\memory.obj" ^
    "%OBJ_DIR%\string.obj" ^
    "%OBJ_DIR%\MyWstring.obj" ^
    "%OBJ_DIR%\Syscalls_cpp.obj" ^
    "%SYSCALL_OBJ%" ^
    "%RES_OBJ%" ^
    kernel32.lib user32.lib bcrypt.lib crypt32.lib advapi32.lib

if !errorlevel! neq 0 goto :error

echo [+] Build success: %OUT%
dir "%OUT%"
pause
exit /b 0

:error
echo [-] Build error occurred!
pause
exit /b 1
