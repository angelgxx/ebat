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
    p.add_argument("--image", default=os.environ.get("BUILDER_IMAGE", "c2-builder"))
    a = p.parse_args()

    run([sys.executable, os.path.join(HERE, "build_config.py"),
         "--host", a.host, "--port", str(a.port)])

    if sys.platform.startswith("win"):
        env = os.environ.copy()
        env["NO_PAUSE"] = "1"
        run(["cmd", "/c", "test_build.bat"], env=env)
        run(["cmd", "/c", "build_reflective.bat"], env=env)
        return

    py = sys.executable
    if have_local_xwin():
        run([py, os.path.join(HERE, "build_linux.py"), "--target", "dll", "--name", "agent"])
        run([py, os.path.join(HERE, "build_linux.py"), "--target", "exe", "--name", "agent"])
        return

    docker = os.environ.get("DOCKER", "docker")
    run([docker, "run", "--rm",
         "-u", "%d:%d" % (os.getuid(), os.getgid()),
         "-v", HERE + ":/work",
         "-e", "XWIN_DIR=/opt/xwin",
         "-e", "XWIN_SHIM=/opt/xwin-shim",
         a.image, "bash", "-c",
         "python3 build_linux.py --target dll --name agent && python3 build_linux.py --target exe --name agent"])


if __name__ == "__main__":
    main()
