import argparse
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def run(cmd, env=None):
    print("[*] " + " ".join(cmd))
    r = subprocess.run(cmd, cwd=HERE, env=env)
    if r.returncode != 0:
        raise SystemExit("failed: %s (exit %d)" % (cmd[0], r.returncode))


def have_local_xwin():
    for p in [os.environ.get("XWIN_DIR", ""), "/opt/xwin", os.path.expanduser("~/.xwin")]:
        if p and os.path.isdir(os.path.join(p, "sdk")) and os.path.isdir(os.path.join(p, "crt")):
            return True
    return False


def main():
    p = argparse.ArgumentParser()
    p.add_argument("host")
    p.add_argument("port", type=int)
    p.add_argument("--target", default="both", choices=["dll", "exe", "both"],
                   help="what to build: reflective DLL, standalone EXE, or both")
    p.add_argument("--name", default="agent", help="output base name")
    p.add_argument("--image", default=os.environ.get("BUILDER_IMAGE", "c2-builder"))
    a = p.parse_args()

    run([sys.executable, os.path.join(HERE, "build_config.py"),
         "--host", a.host, "--port", str(a.port)])

    targets = ["dll", "exe"] if a.target == "both" else [a.target]

    if sys.platform.startswith("win"):
        env = os.environ.copy()
        env["NO_PAUSE"] = "1"
        if "exe" in targets:
            run(["cmd", "/c", "test_build.bat"], env=env)
        if "dll" in targets:
            run(["cmd", "/c", "build_reflective.bat", a.name], env=env)
        return

    py = sys.executable
    if have_local_xwin():
        for target in targets:
            run([py, os.path.join(HERE, "build_linux.py"),
                 "--target", target, "--name", a.name])
        return

    docker = os.environ.get("DOCKER", "docker")
    build_cmd = " && ".join(
        "python3 build_linux.py --target %s --name %s" % (target, a.name)
        for target in targets
    )
    run([docker, "run", "--rm",
         "-u", "%d:%d" % (os.getuid(), os.getgid()),
         "-v", HERE + ":/work",
         "-e", "XWIN_DIR=/opt/xwin",
         "-e", "XWIN_SHIM=/opt/xwin-shim",
         a.image, "bash", "-c", build_cmd])


if __name__ == "__main__":
    main()
