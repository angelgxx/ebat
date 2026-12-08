import argparse
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def run(cmd, env=None):
    print("[*] " + " ".join(cmd))
    r = subprocess.run(cmd, cwd=HERE, env=env)
    if r.returncode != 0:
        raise SystemExit(f"failed: {cmd[0]} (exit {r.returncode})")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("host")
    p.add_argument("port", type=int)
    a = p.parse_args()

    run([sys.executable, os.path.join(HERE, "build_config.py"),
         "--host", a.host, "--port", str(a.port)])

    env = os.environ.copy()
    env["NO_PAUSE"] = "1"

    if sys.platform.startswith("win"):
        run(["cmd", "/c", "test_build.bat"], env=env)
        run(["cmd", "/c", "build_reflective.bat"], env=env)
    else:
        print("[!] build requires Windows (cl.exe/msvc). config.h generated only.")


if __name__ == "__main__":
    main()
