#!/usr/bin/env python3

import argparse
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_XWIN = os.environ.get("XWIN_DIR", "/opt/xwin")


def find_xwin():
    for p in [os.environ.get("XWIN_DIR", ""), "/opt/xwin", os.path.expanduser("~/.xwin"), "/tmp/opencode/xwin"]:
        if p and os.path.isdir(os.path.join(p, "sdk")) and os.path.isdir(os.path.join(p, "crt")):
            return p
    return None


def ensure_shim():
    shim = os.environ.get("XWIN_SHIM", "")
    if shim and os.path.isdir(shim):
        return shim
    for cand in ["/opt/xwin-shim", os.path.expanduser("~/.xwin-shim"), os.path.join(HERE, "docker", ".shim")]:
        if os.path.isdir(cand) and os.listdir(cand):
            return cand
    d = os.path.join(HERE, ".xwin-shim")
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "Winsock2.h"), "w") as f:
        f.write("#include <winsock2.h>\n")
    with open(os.path.join(d, "TlHelp32.h"), "w") as f:
        f.write("#include <tlhelp32.h>\n")
    return d


def inc_flags(xw):
    sdk_um = os.path.join(xw, "sdk", "include", "um")
    sdk_shared = os.path.join(xw, "sdk", "include", "shared")
    sdk_ucrt = os.path.join(xw, "sdk", "include", "ucrt")
    crt = os.path.join(xw, "crt", "include")
    shim = os.environ.get("XWIN_SHIM", "")
    if not (shim and os.path.isdir(shim)):
        shim = ensure_shim()
    args = []
    if shim and os.path.isdir(shim):
        args += ["-imsvc", shim]
    args += [
        "-imsvc", sdk_um,
        "-imsvc", sdk_shared,
        "-imsvc", sdk_ucrt,
        "-imsvc", crt,
    ]
    return args


def lib_flags(xw):
    sdk_um = os.path.join(xw, "sdk", "lib", "um", "x86_64")
    sdk_ucrt = os.path.join(xw, "sdk", "lib", "ucrt", "x86_64")
    crt = os.path.join(xw, "crt", "lib", "x86_64")
    return ["/LIBPATH:" + sdk_um, "/LIBPATH:" + sdk_ucrt, "/LIBPATH:" + crt]


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--target", default="dll", choices=["dll", "exe"])
    p.add_argument("--out", default="")
    p.add_argument("--name", default="agent")
    a = p.parse_args()

    xw = find_xwin()
    if not xw:
        xwin_bin = shutil.which("xwin")
        out = os.environ.get("XWIN_DIR", "/opt/xwin")
        if xwin_bin:
            print("[*] xwin sysroot missing, splatting to " + out)
            r = subprocess.run([xwin_bin, "--accept-license", "--arch", "x86_64", "splat", "--output", out])
            if r.returncode == 0:
                xw = out if os.path.isdir(os.path.join(out, "sdk")) else None
        if not xw:
            print("xwin sysroot not found. Install xwin and run: "
                  "xwin --accept-license --arch x86_64 splat --output /opt/xwin", file=sys.stderr)
            return 1

    cc = os.environ.get("CLANG_CL", "clang-cl")
    ml_env = os.environ.get("LLVM_ML", "")
    ld = os.environ.get("LLD_LINK", "lld-link")

    if not shutil.which(cc):
        clang = shutil.which("clang") or "/usr/bin/clang"
        cc_list = [clang, "--driver-mode=cl"]
    else:
        cc_list = [cc]

    if not shutil.which(ld):
        lld = shutil.which("lld") or shutil.which("ld.lld") or "/usr/bin/lld"
        ld_list = [lld, "-flavor", "link"]
    else:
        ld_list = [ld]

    def find_ml(extra_arch_args):
        cands = [ml_env] if ml_env else []
        cands += ["llvm-ml64", "llvm-ml", "llvm-ml-18", "llvm-ml-17", "llvm-ml-16",
                  "llvm-ml-15", "llvm-ml-14", "ml64"]
        for c in cands:
            if not c:
                continue
            p = shutil.which(c)
            if p:
                if os.path.basename(p).startswith("llvm-ml64"):
                    return [p], []
                return [p] + extra_arch_args, []
        import glob
        for p in sorted(glob.glob("/usr/lib/llvm-*/bin/llvm-ml"), reverse=True):
            return [p] + extra_arch_args, []
        raise SystemExit("no assembler found (llvm-ml64/llvm-ml/ml64)")

    ml_cmd, ml_extra = find_ml(["--m64"])

    outdir = os.path.join(HERE, "builds", "agents")
    os.makedirs(outdir, exist_ok=True)

    common_inc = ["/I.", "/I", "crt", "/I", "core", "/I", "network", "/I", "crypto",
                  "/I", "Utils", "/I", "api_resolver", "/I", "execute", "/I", "reflective", "/I", "evasion/sys",
                  "/I", "evasion/spoof/include"]
    base = ["/nologo", "/c", "/O2", "/MT", "/GS-", "/guard:cf-", "/std:c++17", "/EHsc",
            "/clang:-fno-threadsafe-statics",
            "/DREFLECTIVEDLLINJECTION_CUSTOM_DLLMAIN", "/DSPOOF_LOG_LEVEL=0"] + inc_flags(xw) + common_inc

    objs = []
    srcs = [
        "evasion/anti-sandbox/antisandbox.cpp", "execute/execute.cpp", "execute/shell.cpp",
        "core/agent.cpp", "core/GetTargetInfo.cpp", "core/AgentId.cpp", "core/AgentConfig.cpp",
        "Utils/Utils.cpp", "evasion/patching/etw_patching.cpp", "evasion/sleeping/sleeping.cpp", "evasion/sleeping/ekko.cpp", "Utils/json.cpp",
        "evasion/spoof/spoof_beacon.cpp",
        "evasion/sys/Syscalls.cpp", "execute/steganography.cpp", "api_resolver/resolver.cpp",
        "network/network.cpp", "crypto/crypto.cpp", "crt/memory.cpp", "crt/string.cpp",
        "crt/MyWstring.cpp",
    ]
    # C sources of the stack-spoof engine (compiled as C, not C++).
    spoof_srcs = [
        "evasion/spoof/src/core/spoof_call.c", "evasion/spoof/src/core/stackspoof.c",
        "evasion/spoof/src/cache/anchor_cache.c", "evasion/spoof/src/hash/hash_tables.c",
        "evasion/spoof/src/hash/sphinx_hash.c", "evasion/spoof/src/pe/module_info.c",
        "evasion/spoof/src/pe/peb_walk.c", "evasion/spoof/src/pe/pe_parser.c",
        "evasion/spoof/src/scan/anchor_validator.c", "evasion/spoof/src/scan/gadget_finder.c",
        "evasion/spoof/src/scan/memory_scanner.c",
    ]
    c_base = ["/nologo", "/c", "/O2", "/MT", "/GS-", "/guard:cf-", "/TC",
              "/DREFLECTIVEDLLINJECTION_CUSTOM_DLLMAIN", "/DSPOOF_LOG_LEVEL=0"] + inc_flags(xw) + common_inc
    entry = "reflective/ReflectiveDll.cpp" if a.target == "dll" else "main.cpp"

    def run(cmd):
        print("[*] " + " ".join(cmd))
        r = subprocess.run(cmd, cwd=HERE)
        if r.returncode != 0:
            raise SystemExit("failed: " + cmd[0])

    run(ml_cmd + ["/c", "/Fo", os.path.join(outdir, "syscall.obj")] + ml_extra + ["evasion/sys/Syscalls.asm"])
    objs.append(os.path.join(outdir, "syscall.obj"))

    # Stack-spoof proxy trampoline (MASM).
    run(ml_cmd + ["/c", "/Fo", os.path.join(outdir, "proxy.obj")] + ml_extra + ["evasion/spoof/asm/proxy_trampoline.asm"])
    objs.append(os.path.join(outdir, "proxy.obj"))

    for s in [entry] + srcs:
        o = os.path.join(outdir, os.path.basename(s).replace(".cpp", ".obj"))
        extra = []
        if s == "reflective/ReflectiveLoader.c":
            extra = ["/DWIN_X64", "/clang:-fno-jump-tables"]
        run(cc_list + base + extra + ["/Fo" + o, s])
        objs.append(o)

    for s in spoof_srcs:
        o = os.path.join(outdir, "spo_" + os.path.basename(s).replace(".c", ".obj"))
        run(cc_list + c_base + ["/Fo" + o, s])
        objs.append(o)

    # ReflectiveLoader runs from the raw file buffer (not an image-mapped section),
    # so it must not reference compiler-generated data tables in .rdata.
    run(cc_list + ["/c", "/O2", "/GS-", "/GL-", "/guard:cf-", "/DWIN_X64", "/clang:-fno-jump-tables",
         "/DREFLECTIVEDLLINJECTION_CUSTOM_DLLMAIN", "/I.", "/I", "reflective", "/I", "evasion/sys"]
        + inc_flags(xw) + ["/Fo" + os.path.join(outdir, "ReflectiveLoader.obj"),
                           "reflective/ReflectiveLoader.c"])
    objs.append(os.path.join(outdir, "ReflectiveLoader.obj"))

    ext = ".dll" if a.target == "dll" else ".exe"
    out = os.path.join(outdir, (a.name + ext))
    link = ld_list + ["/OUT:" + out, "/MACHINE:X64", "/GUARD:NO", "/OPT:REF", "/OPT:ICF",
            "/NODEFAULTLIB:libucrt.lib", "/DEFAULTLIB:ucrt.lib"] + lib_flags(xw)
    if a.target == "dll":
        link += ["/DLL"]
    else:
        link += ["/SUBSYSTEM:CONSOLE"]
    link += objs
    link += ["kernel32.lib", "user32.lib", "winhttp.lib", "bcrypt.lib", "crypt32.lib",
             "advapi32.lib", "ws2_32.lib", "iphlpapi.lib", "psapi.lib", "shlwapi.lib", "ntdll.lib"]
    run(link)
    print("[+] " + out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
