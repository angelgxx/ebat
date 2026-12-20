@echo off
setlocal EnableDelayedExpansion

:: ===========================================================================
::  Reflective DLL build config
::  Собирает бикон как reflective DLL (agent.dll), а не как EXE.
::  Точка входа: beacon\reflective\ReflectiveDll.cpp (DllMain -> BeaconThread)
::  ReflectiveLoader: beacon\reflective\ReflectiveLoader.c (Stephen Fewer)
:: ===========================================================================

set AGENT_NAME=%~1
if "%AGENT_NAME%"=="" set AGENT_NAME=agent

set "BUILD_DIR=%~dp0builds\agents"
if not exist "%BUILD_DIR%" mkdir "%BUILD_DIR%"
set "OUT=%BUILD_DIR%\%AGENT_NAME%.dll"

echo ============================================
echo [*] Build type: REFLECTIVE DLL (x64)
echo [*] Agent name: %AGENT_NAME%.dll
echo [*] Output:     %OUT%
echo ============================================

set "VS_DIR=C:\PROGRA~1\MICROS~1\18\Community"
set "MSVC_VER=14.51.36231"
set "CL_EXE=%VS_DIR%\VC\Tools\MSVC\%MSVC_VER%\bin\Hostx64\x64\cl.exe"
set "ML64_EXE=%VS_DIR%\VC\Tools\MSVC\%MSVC_VER%\bin\Hostx64\x64\ml64.exe"

if not exist "%CL_EXE%" (
    echo [-] cl.exe not found: %CL_EXE%
    pause
    exit /b 1
)
if not exist "%ML64_EXE%" (
    echo [-] ml64.exe not found: %ML64_EXE%
    pause
    exit /b 1
)

set "SDK_DIR=C:\PROGRA~2\WI3CF2~1\10"
set "SDK_VER=10.0.26100.0"
set "INCLUDE=%VS_DIR%\VC\Tools\MSVC\%MSVC_VER%\include;%SDK_DIR%\Include\%SDK_VER%\ucrt;%SDK_DIR%\Include\%SDK_VER%\um;%SDK_DIR%\Include\%SDK_VER%\shared;%SDK_DIR%\Include\%SDK_VER%\winrt"
set "LIB=%VS_DIR%\VC\Tools\MSVC\%MSVC_VER%\lib\x64;%SDK_DIR%\Lib\%SDK_VER%\ucrt\x64;%SDK_DIR%\Lib\%SDK_VER%\um\x64"

:: --- MASM: Syscalls.asm ---
echo [*] Assembling Syscalls.asm...
"%ML64_EXE%" /c /Fo"evasion\sys\Syscalls.obj" /I"%VS_DIR%\VC\Tools\MSVC\%MSVC_VER%\include" evasion\sys\Syscalls.asm
if %errorlevel% neq 0 (
    echo [-] Assembly FAILED
    pause
    exit /b 1
)

:: --- MASM: stack-spoof proxy trampoline ---
echo [*] Assembling evasion\spoof\asm\proxy_trampoline.asm...
"%ML64_EXE%" /c /Fo"evasion\spoof\asm\proxy_trampoline.obj" /I"%VS_DIR%\VC\Tools\MSVC\%MSVC_VER%\include" evasion\spoof\asm\proxy_trampoline.asm
if %errorlevel% neq 0 (
    echo [-] Assembly FAILED
    pause
    exit /b 1
)

:: --- ReflectiveLoader.c (спецфлаги: position-independent, свой DllMain) ---
:: /Od обязателен: ReflectiveLoader выполняется из сырого файлового буфера, а не
:: из image-mapped секции, поэтому нельзя допускать генерацию jump table в .rdata.
echo [*] Compiling ReflectiveLoader.c...
"%CL_EXE%" /c /Od /GS- /GL- /guard:cf- /DWIN_X64 /DREFLECTIVEDLLINJECTION_CUSTOM_DLLMAIN ^
    /I. /I reflective /I evasion\sys ^
    /Fo"reflective\ReflectiveLoader.obj" reflective\ReflectiveLoader.c
if %errorlevel% neq 0 (
    echo [-] ReflectiveLoader compile FAILED
    pause
    exit /b 1
)

:: --- Все модули бикона + ReflectiveDll.cpp (без main.cpp) ---
echo [*] Compiling beacon modules...

:: /Zc:threadSafeInit- is required for reflective loading: thread-safe local
:: statics use the image's _tls_index/TLS block, which ReflectiveLoader does not map.
"%CL_EXE%" /EHsc /MT /GS- /guard:cf- /std:c++17 /Zc:threadSafeInit- /DREFLECTIVEDLLINJECTION_CUSTOM_DLLMAIN /DSPOOF_LOG_LEVEL=0 ^
    /I. ^
    /I crt ^
    /I core ^
    /I network ^
    /I crypto ^
    /I Utils ^
    /I api_resolver ^
    /I execute ^
    /I reflective ^
    /I evasion\spoof\include ^
    /c ^
    reflective\ReflectiveDll.cpp ^
    evasion\anti-sandbox\antisandbox.cpp ^
    execute\execute.cpp ^
    execute\shell.cpp ^
    core\agent.cpp ^
    core\GetTargetInfo.cpp ^
    core\AgentId.cpp ^
    Utils\Utils.cpp ^
    evasion\patching\etw_patching.cpp ^
    evasion\sleeping\sleeping.cpp ^
    evasion\sleeping\ekko.cpp ^
    evasion\spoof\spoof_beacon.cpp ^
    evasion\sys\Syscalls.cpp ^
    Utils\json.cpp ^
    core\AgentConfig.cpp ^
    execute\steganography.cpp ^
    api_resolver\resolver.cpp ^
    network\network.cpp ^
    crypto\crypto.cpp ^
    crt\memory.cpp ^
    crt\string.cpp ^
    crt\MyWstring.cpp

if %errorlevel% neq 0 (
    echo [-] Compilation FAILED
    pause
    exit /b 1
)

:: --- stack-spoof engine (C sources) ---
echo [*] Compiling stack-spoof engine (C)...
"%CL_EXE%" /TC /c /O2 /MT /GS- /guard:cf- /DSPOOF_LOG_LEVEL=0 ^
    /I. /I crt /I core /I network /I crypto /I Utils /I api_resolver /I execute /I reflective /I evasion\sys /I evasion\spoof\include ^
    evasion\spoof\src\core\spoof_call.c ^
    evasion\spoof\src\core\stackspoof.c ^
    evasion\spoof\src\cache\anchor_cache.c ^
    evasion\spoof\src\hash\hash_tables.c ^
    evasion\spoof\src\hash\sphinx_hash.c ^
    evasion\spoof\src\pe\module_info.c ^
    evasion\spoof\src\pe\peb_walk.c ^
    evasion\spoof\src\pe\pe_parser.c ^
    evasion\spoof\src\scan\anchor_validator.c ^
    evasion\spoof\src\scan\gadget_finder.c ^
    evasion\spoof\src\scan\memory_scanner.c
if %errorlevel% neq 0 (
    echo [-] stack-spoof compile FAILED
    pause
    exit /b 1
)

:: --- Link: DLL ---
echo [*] Linking reflective DLL...

"%CL_EXE%" /LD ^
    ReflectiveDll.obj ^
    reflective\ReflectiveLoader.obj ^
    antisandbox.obj ^
    execute.obj ^
    shell.obj ^
    agent.obj ^
    GetTargetInfo.obj ^
    AgentId.obj ^
    Utils.obj ^
    etw_patching.obj ^
    sleeping.obj ^
    ekko.obj ^
    spoof_beacon.obj ^
    spoof_call.obj ^
    stackspoof.obj ^
    anchor_cache.obj ^
    hash_tables.obj ^
    sphinx_hash.obj ^
    module_info.obj ^
    peb_walk.obj ^
    pe_parser.obj ^
    anchor_validator.obj ^
    gadget_finder.obj ^
    memory_scanner.obj ^
    Syscalls.obj ^
    json.obj ^
    AgentConfig.obj ^
    steganography.obj ^
    resolver.obj ^
    network.obj ^
    crypto.obj ^
    memory.obj ^
    string.obj ^
    MyWstring.obj ^
    /link /OUT:"%OUT%" /GUARD:NO ^
    kernel32.lib user32.lib gdi32.lib winspool.lib shell32.lib ole32.lib oleaut32.lib uuid.lib comdlg32.lib advapi32.lib ^
    winhttp.lib bcrypt.lib crypt32.lib ^
    ws2_32.lib iphlpapi.lib psapi.lib shlwapi.lib ntdll.lib ^
    evasion\sys\Syscalls.obj ^
    evasion\spoof\asm\proxy_trampoline.obj

if %errorlevel% neq 0 (
    echo [-] Linking FAILED
    pause
    exit /b 1
)

echo [+] Done: %OUT%
dir "%OUT%"
pause
endlocal
