#!/usr/bin/env python3

import argparse
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def find_xwin():
    for p in [os.environ.get("XWIN_DIR", ""), "/opt/xwin", os.path.expanduser("~/.xwin"), "/tmp/opencode/xwin"]:
        if p and os.path.isdir(os.path.join(p, "sdk")) and os.path.isdir(os.path.join(p, "crt")):
            return p
    return None


def ensure_shim():
    shim = os.environ.get("XWIN_SHIM", "")
    if shim and os.path.isdir(shim):
        return shim
    for cand in [
        "/opt/xwin-shim",
        os.path.expanduser("~/.xwin-shim"),
        os.path.join(HERE, ".xwin-shim"),
        os.path.join(HERE, "..", "..", "beacon", ".xwin-shim"),
    ]:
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
    args = ["-imsvc", ensure_shim(), "-imsvc", sdk_um, "-imsvc", sdk_shared,
            "-imsvc", sdk_ucrt, "-imsvc", crt]
    return args


def lib_flags(xw):
    sdk_um = os.path.join(xw, "sdk", "lib", "um", "x86_64")
    sdk_ucrt = os.path.join(xw, "sdk", "lib", "ucrt", "x86_64")
    crt = os.path.join(xw, "crt", "lib", "x86_64")
    return ["/LIBPATH:" + sdk_um, "/LIBPATH:" + sdk_ucrt, "/LIBPATH:" + crt]


CPP_SRCS = [
    "main.cpp",
    "execute/Steganography.cpp",
    "execute/injector.cpp",
    "parser/dll_parser.cpp",
    "Utils/junk.cpp",
    "crt/memory.cpp",
    "crt/string.cpp",
    "crt/MyWstring.cpp",
    "api_resolver/resolver.cpp",
    "Utils/json.cpp",
    "Utils/Utils.cpp",
    "network/network.cpp",
    "crypto/crypto.cpp",
    "sys/Syscalls.cpp",
    "evasion/patching/etw_patching.cpp",
    "evasion/spoof/spoof_beacon.cpp",
]

C_SRCS = [
    "evasion/spoof/src/core/spoof_call.c",
    "evasion/spoof/src/core/stackspoof.c",
    "evasion/spoof/src/cache/anchor_cache.c",
    "evasion/spoof/src/hash/hash_tables.c",
    "evasion/spoof/src/hash/sphinx_hash.c",
    "evasion/spoof/src/pe/module_info.c",
    "evasion/spoof/src/pe/peb_walk.c",
    "evasion/spoof/src/pe/pe_parser.c",
    "evasion/spoof/src/scan/anchor_validator.c",
    "evasion/spoof/src/scan/gadget_finder.c",
    "evasion/spoof/src/scan/memory_scanner.c",
]


def main():
    p = argparse.ArgumentParser(description="Cross-build exe_stager on Linux")
    p.add_argument("--out", default="bghelper.exe", help="output exe name")
    a = p.parse_args()

    xw = find_xwin()
    if not xw:
        print("xwin sysroot not found. Install xwin and run: "
              "xwin --accept-license --arch x86_64 splat --output /opt/xwin", file=sys.stderr)
        return 1

    cc = os.environ.get("CLANG_CL", "clang-cl")
    ld = os.environ.get("LLD_LINK", "lld-link")
    ml_env = os.environ.get("LLVM_ML", "")

    if shutil.which(cc):
        cc_list = [cc]
    else:
        clang = shutil.which("clang") or "/usr/bin/clang"
        cc_list = [clang, "--driver-mode=cl"]

    if shutil.which(ld):
        ld_list = [ld]
    else:
        lld = shutil.which("lld") or shutil.which("ld.lld") or "/usr/bin/lld"
        ld_list = [lld, "-flavor", "link"]

    ml_cmd = None
    cands = [ml_env] if ml_env else []
    cands += ["llvm-ml64", "llvm-ml", "llvm-ml-18", "llvm-ml-17", "llvm-ml-16",
              "llvm-ml-15", "llvm-ml-14", "ml64"]
    for c in cands:
        if not c:
            continue
        path = shutil.which(c)
        if path:
            if os.path.basename(path).startswith("llvm-ml64"):
                ml_cmd = [path]
            else:
                ml_cmd = [path, "--m64"]
            break
    if not ml_cmd:
        import glob
        for path in sorted(glob.glob("/usr/lib/llvm-*/bin/llvm-ml"), reverse=True):
            ml_cmd = [path, "--m64"]
            break
    if not ml_cmd:
        print("no assembler found (llvm-ml64/llvm-ml/ml64)", file=sys.stderr)
        return 1

    out_dir = os.path.join(HERE, "builds")
    obj_dir = os.path.join(HERE, "object_exe")
    os.makedirs(out_dir, exist_ok=True)
    os.makedirs(obj_dir, exist_ok=True)

    inc = inc_flags(xw)
    local_inc = ["/I.", "/Icrt", "/Iapi_resolver", "/Isys", "/Ievasion/spoof/include"]
    cxx_base = ["/nologo", "/c", "/O2", "/MT", "/GS-", "/std:c++17", "/EHs-c-",
                "/DSPOOF_LOG_LEVEL=0"] + inc + local_inc
    c_base = ["/nologo", "/c", "/O2", "/MT", "/GS-", "/TC",
              "/DSPOOF_LOG_LEVEL=0"] + inc + local_inc

    def run(cmd):
        print("[*] " + " ".join(cmd))
        r = subprocess.run(cmd, cwd=HERE)
        if r.returncode != 0:
            raise SystemExit("failed: %s (exit %d)" % (cmd[0], r.returncode))

    objs = []

    syscall_obj = os.path.join(obj_dir, "syscall.obj")
    run(ml_cmd + ["/c", "/Fo", syscall_obj, "sys/Syscalls.asm"])
    objs.append(syscall_obj)

    proxy_obj = os.path.join(obj_dir, "proxy.obj")
    run(ml_cmd + ["/c", "/Fo", proxy_obj, "evasion/spoof/asm/proxy_trampoline.asm"])
    objs.append(proxy_obj)

    for src in CPP_SRCS:
        obj = os.path.join(obj_dir, os.path.basename(src).replace(".cpp", ".obj"))
        run(cc_list + cxx_base + ["/Fo" + obj, src])
        objs.append(obj)

    for src in C_SRCS:
        obj = os.path.join(obj_dir, os.path.basename(src).replace(".c", ".obj"))
        run(cc_list + c_base + ["/Fo" + obj, src])
        objs.append(obj)

    out = os.path.join(out_dir, a.out)
    link = ld_list + [
        "/OUT:" + out,
        "/SUBSYSTEM:CONSOLE",
        "/MACHINE:X64",
        "/GUARD:NO",
        "/OPT:REF",
        "/OPT:ICF",
        "/FILEALIGN:512",
        "/NODEFAULTLIB:libucrt.lib",
        "/DEFAULTLIB:ucrt.lib",
    ] + lib_flags(xw) + objs + [
        "kernel32.lib", "user32.lib", "winhttp.lib", "bcrypt.lib",
        "crypt32.lib", "advapi32.lib", "libcmt.lib", "libvcruntime.lib",
    ]
    run(link)
    print("[+] " + out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
