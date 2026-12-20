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
set CXXFLAGS=/c /O2 /MT /GS- /std:c++17 /EHs-c- /I. /I crt /I api_resolver /I sys /I evasion\spoof\include /DSPOOF_LOG_LEVEL=0
set CFLAGS=/c /O2 /MT /GS- /TC /I. /I crt /I api_resolver /I sys /I evasion\spoof\include /DSPOOF_LOG_LEVEL=0

:: ============================================
:: MASM
:: ============================================
set "SYSCALL_OBJ="
if exist "sys\Syscalls.asm" (
    echo [*] MASM: sys\Syscalls.asm...
    "%ML64_EXE%" /c /Fo"%OBJ_DIR%\syscall.obj" /I"%VCToolsInstallDir%\include" sys\Syscalls.asm
    if !errorlevel! neq 0 goto :error
    set "SYSCALL_OBJ=%OBJ_DIR%\syscall.obj"
) else (
    echo [!] sys\Syscalls.asm not found - skipping MASM
)

set "PROXY_OBJ="
if exist "evasion\spoof\asm\proxy_trampoline.asm" (
    echo [*] MASM: evasion\spoof\asm\proxy_trampoline.asm...
    "%ML64_EXE%" /c /Fo"%OBJ_DIR%\proxy.obj" /I"%VCToolsInstallDir%\include" evasion\spoof\asm\proxy_trampoline.asm
    if !errorlevel! neq 0 goto :error
    set "PROXY_OBJ=%OBJ_DIR%\proxy.obj"
) else (
    echo [-] evasion\spoof\asm\proxy_trampoline.asm not found
    goto :error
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

"%CL_EXE%" %CXXFLAGS% /Fo"%OBJ_DIR%\etw_patching.obj" evasion\patching\etw_patching.cpp
if !errorlevel! neq 0 goto :error

"%CL_EXE%" %CXXFLAGS% /Fo"%OBJ_DIR%\spoof_beacon.obj" evasion\spoof\spoof_beacon.cpp
if !errorlevel! neq 0 goto :error

:: ============================================
:: C compile (stack-spoof engine, /TC)
:: ============================================
echo [*] Compiling stack-spoof engine (C)...

"%CL_EXE%" %CFLAGS% /Fo"%OBJ_DIR%\spoof_call.obj" evasion\spoof\src\core\spoof_call.c
if !errorlevel! neq 0 goto :error

"%CL_EXE%" %CFLAGS% /Fo"%OBJ_DIR%\stackspoof.obj" evasion\spoof\src\core\stackspoof.c
if !errorlevel! neq 0 goto :error

"%CL_EXE%" %CFLAGS% /Fo"%OBJ_DIR%\anchor_cache.obj" evasion\spoof\src\cache\anchor_cache.c
if !errorlevel! neq 0 goto :error

"%CL_EXE%" %CFLAGS% /Fo"%OBJ_DIR%\hash_tables.obj" evasion\spoof\src\hash\hash_tables.c
if !errorlevel! neq 0 goto :error

"%CL_EXE%" %CFLAGS% /Fo"%OBJ_DIR%\sphinx_hash.obj" evasion\spoof\src\hash\sphinx_hash.c
if !errorlevel! neq 0 goto :error

"%CL_EXE%" %CFLAGS% /Fo"%OBJ_DIR%\module_info.obj" evasion\spoof\src\pe\module_info.c
if !errorlevel! neq 0 goto :error

"%CL_EXE%" %CFLAGS% /Fo"%OBJ_DIR%\peb_walk.obj" evasion\spoof\src\pe\peb_walk.c
if !errorlevel! neq 0 goto :error

"%CL_EXE%" %CFLAGS% /Fo"%OBJ_DIR%\pe_parser.obj" evasion\spoof\src\pe\pe_parser.c
if !errorlevel! neq 0 goto :error

"%CL_EXE%" %CFLAGS% /Fo"%OBJ_DIR%\anchor_validator.obj" evasion\spoof\src\scan\anchor_validator.c
if !errorlevel! neq 0 goto :error

"%CL_EXE%" %CFLAGS% /Fo"%OBJ_DIR%\gadget_finder.obj" evasion\spoof\src\scan\gadget_finder.c
if !errorlevel! neq 0 goto :error

"%CL_EXE%" %CFLAGS% /Fo"%OBJ_DIR%\memory_scanner.obj" evasion\spoof\src\scan\memory_scanner.c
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
    %OBJ_DIR%\etw_patching.obj ^
    %OBJ_DIR%\spoof_beacon.obj ^
    %OBJ_DIR%\spoof_call.obj ^
    %OBJ_DIR%\stackspoof.obj ^
    %OBJ_DIR%\anchor_cache.obj ^
    %OBJ_DIR%\hash_tables.obj ^
    %OBJ_DIR%\sphinx_hash.obj ^
    %OBJ_DIR%\module_info.obj ^
    %OBJ_DIR%\peb_walk.obj ^
    %OBJ_DIR%\pe_parser.obj ^
    %OBJ_DIR%\anchor_validator.obj ^
    %OBJ_DIR%\gadget_finder.obj ^
    %OBJ_DIR%\memory_scanner.obj ^
    %SYSCALL_OBJ% ^
    %PROXY_OBJ% ^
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
