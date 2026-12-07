@echo off
setlocal EnableDelayedExpansion

cd /d "%~dp0"

set "OUT_DIR=%CD%\builds\"
if not defined BUILD_OUT_NAME set "BUILD_OUT_NAME=bghelper.exe"
set "OUT=%OUT_DIR%%BUILD_OUT_NAME%"
set "OBJ_DIR=object_exe"

if not exist "%OUT_DIR%" mkdir "%OUT_DIR%"
if not exist "%OBJ_DIR%" mkdir "%OBJ_DIR%"

echo ============================================
echo [*] Build Type: CONSOLE EXE (VS Tools Llvm x64, LLD Linker)
echo [*] Output:      %OUT%
echo [*] Obj dir:     %OBJ_DIR%
echo ============================================

:: 1. Инициализируем окружение MSVC (для MASM и заголовков Windows)
set "VS_DIR=C:\Program Files\Microsoft Visual Studio\18\Community"
call "%VS_DIR%\VC\Auxiliary\Build\vcvars64.bat"

:: 2. Точные пути к Clang и lld-link внутри папки Llvm\x64\bin
set "LLVM_BIN=%VS_DIR%\VC\Tools\Llvm\x64\bin"
set "CL_EXE=%LLVM_BIN%\clang-cl.exe"
set "LLD_LINK=%LLVM_BIN%\lld-link.exe"

:: 3. MASM (оставляем от MSVC)
set "ML64_EXE=%VCToolsInstallDir%\bin\Hostx64\x64\ml64.exe"

:: 4. Флаги компиляции
set CXXFLAGS=/c /O2 /MT /GS- /std:c++17 /EHs-c- /I. /I crt /I api_resolver /I sys

:: ============================================
:: MASM
:: ============================================
set "SYSCALL_OBJ="
if exist "sys\Syscalls.asm" (
    echo [*] MASM: sys\Syscalls.asm...
    "%ML64_EXE%" /c /Fo "%OBJ_DIR%\syscall.obj" sys\Syscalls.asm
    if !errorlevel! neq 0 goto :error
    set "SYSCALL_OBJ=%OBJ_DIR%\syscall.obj"
) else (
    echo [!] sys\Syscalls.asm not found - skipping MASM
)

:: ============================================
:: C++ compile (clang-cl)
:: ============================================
echo [*] Compiling with Clang-CL (VS Tools Llvm x64)...

"%CL_EXE%" %CXXFLAGS% /Fo"%OBJ_DIR%\main.obj" main.cpp
if !errorlevel! neq 0 goto :error

"%CL_EXE%" %CXXFLAGS% /Fo"%OBJ_DIR%\Steganography.obj" execute/Steganography.cpp
if !errorlevel! neq 0 goto :error

"%CL_EXE%" %CXXFLAGS% /Fo"%OBJ_DIR%\injector.obj" execute/injector.cpp
if !errorlevel! neq 0 goto :error

"%CL_EXE%" %CXXFLAGS% /Fo"%OBJ_DIR%\dll_parser.obj" parser/dll_parser.cpp
if !errorlevel! neq 0 goto :error

"%CL_EXE%" %CXXFLAGS% /Fo"%OBJ_DIR%\junk.obj" Utils\junk.cpp
if !errorlevel! neq 0 goto :error

"%CL_EXE%" %CXXFLAGS% /Fo"%OBJ_DIR%\memory.obj" crt\memory.cpp
if !errorlevel! neq 0 goto :error

"%CL_EXE%" %CXXFLAGS% /Fo"%OBJ_DIR%\string.obj" crt\string.cpp
if !errorlevel! neq 0 goto :error

"%CL_EXE%" %CXXFLAGS% /Fo"%OBJ_DIR%\MyWstring.obj" crt\MyWstring.cpp
if !errorlevel! neq 0 goto :error

"%CL_EXE%" %CXXFLAGS% /Fo"%OBJ_DIR%\resolver.obj" api_resolver\resolver.cpp
if !errorlevel! neq 0 goto :error

"%CL_EXE%" %CXXFLAGS% /Fo"%OBJ_DIR%\json.obj" Utils\json.cpp
if !errorlevel! neq 0 goto :error

"%CL_EXE%" %CXXFLAGS% /Fo"%OBJ_DIR%\utils.obj" Utils\Utils.cpp
if !errorlevel! neq 0 goto :error

"%CL_EXE%" %CXXFLAGS% /Fo"%OBJ_DIR%\network.obj" network\network.cpp
if !errorlevel! neq 0 goto :error

"%CL_EXE%" %CXXFLAGS% /Fo"%OBJ_DIR%\crypto.obj" crypto\crypto.cpp
if !errorlevel! neq 0 goto :error

"%CL_EXE%" %CXXFLAGS% /Fo"%OBJ_DIR%\syscalls.obj" sys\Syscalls.cpp
if !errorlevel! neq 0 goto :error

:: ============================================
:: Link (EXE через lld-link - CONSOLE APP)
:: ============================================
echo [*] Linking with LLD (Console x64)...

"%LLD_LINK%" /OUT:"%OUT%" /SUBSYSTEM:CONSOLE /MACHINE:X64 /GUARD:NO ^
    /OPT:REF /OPT:ICF /FILEALIGN:512 ^
    /NODEFAULTLIB:libucrt.lib /DEFAULTLIB:ucrt.lib ^
    %OBJ_DIR%\main.obj ^
    %OBJ_DIR%\injector.obj ^
    %OBJ_DIR%\dll_parser.obj ^
    %OBJ_DIR%\utils.obj ^
    %OBJ_DIR%\Steganography.obj ^
    %OBJ_DIR%\junk.obj ^
    %OBJ_DIR%\crypto.obj ^
    %OBJ_DIR%\network.obj ^
    %OBJ_DIR%\memory.obj ^
    %OBJ_DIR%\string.obj ^
    %OBJ_DIR%\MyWstring.obj ^
    %OBJ_DIR%\resolver.obj ^
    %OBJ_DIR%\json.obj ^
    %OBJ_DIR%\syscalls.obj ^
    %SYSCALL_OBJ% ^
    kernel32.lib user32.lib winhttp.lib bcrypt.lib crypt32.lib advapi32.lib ^
    libcmt.lib libvcruntime.lib

if !errorlevel! neq 0 goto :error

echo [+] Done: %OUT%
dir "%OUT%"
if not defined NO_PAUSE pause
exit /b 0

:error
echo [-] Build error!
if not defined NO_PAUSE pause
exit /b 1
