@echo off
setlocal EnableDelayedExpansion

set AGENT_NAME=%~3
if "%AGENT_NAME%"=="" set AGENT_NAME=agent

set "BUILD_DIR=%~dp0builds\agents"
if not exist "%BUILD_DIR%" mkdir "%BUILD_DIR%"
set "OUT=%BUILD_DIR%\%AGENT_NAME%.exe"

echo ============================================
echo [*] Agent name: %AGENT_NAME%.exe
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

echo [*] Assembling Syscalls.asm...
"%ML64_EXE%" /c /Fo"evasion\sys\Syscalls.obj" /I"%VS_DIR%\VC\Tools\MSVC\%MSVC_VER%\include" evasion\sys\Syscalls.asm
if %errorlevel% neq 0 (
    echo [-] Assembly FAILED
    pause
    exit /b 1
)

echo [*] Assembling evasion\spoof\asm\proxy_trampoline.asm...
"%ML64_EXE%" /c /Fo"evasion\spoof\asm\proxy_trampoline.obj" /I"%VS_DIR%\VC\Tools\MSVC\%MSVC_VER%\include" evasion\spoof\asm\proxy_trampoline.asm
if %errorlevel% neq 0 (
    echo [-] Assembly FAILED
    pause
    exit /b 1
)

echo [*] Compiling...

"%CL_EXE%" /EHsc /Od /MD /GS- /guard:cf- /std:c++17 /DSPOOF_LOG_LEVEL=0 ^
    /I. ^
    /I crt ^
    /I core ^
    /I network ^
    /I crypto ^
    /I Utils ^
    /I api_resolver ^
    /I evasion\spoof\include ^
    main.cpp ^
    evasion/anti-sandbox/antisandbox.cpp ^
    execute/execute.cpp ^
    execute/shell.cpp ^
    core\agent.cpp ^
    core\GetTargetInfo.cpp ^
    core\AgentId.cpp ^
    Utils\Utils.cpp ^
    evasion\patching\etw_patching.cpp ^
    evasion\sleeping\sleeping.cpp ^
    evasion\sleeping\ekko.cpp ^
    evasion\spoof\spoof_beacon.cpp ^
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
    evasion\spoof\src\scan\memory_scanner.c ^
    evasion/sys/Syscalls.cpp ^
    Utils\json.cpp ^
    core\AgentConfig.cpp ^
    execute/steganography.cpp ^
    api_resolver\resolver.cpp ^
    network\network.cpp ^
    crypto\crypto.cpp ^
    crt\memory.cpp ^
    crt\string.cpp ^
    crt\MyWstring.cpp ^
    /link /GUARD:NO /OUT:"%OUT%" ^
    kernel32.lib user32.lib gdi32.lib winspool.lib shell32.lib ole32.lib oleaut32.lib uuid.lib comdlg32.lib advapi32.lib ^
    winhttp.lib bcrypt.lib crypt32.lib ^
    ws2_32.lib iphlpapi.lib psapi.lib shlwapi.lib ntdll.lib ^
    evasion\sys\Syscalls.obj ^
    evasion\spoof\asm\proxy_trampoline.obj

if %errorlevel% neq 0 (
    echo [-] Compilation FAILED
    pause
    exit /b 1
)

echo [+] Done: %OUT%
dir "%OUT%"
pause
endlocal