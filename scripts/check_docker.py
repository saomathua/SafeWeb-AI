"""Local Docker test in an isolated compose project. Ports 8000/8501 must be free."""
import subprocess
import sys
import uuid
from pathlib import Path

root = Path(__file__).resolve().parents[1]
project = "safeweb-check-" + uuid.uuid4().hex[:10]


def run(*args):
    subprocess.run(args, cwd=root, check=True)


if __name__ == "__main__":
    compose = ["docker", "compose", "-p", project]
    run(*compose, "config", "--quiet")
    run("docker", "build", "--target", "test", "-t", project, ".")
    try:
        run("docker", "run", "--rm", "--network", "none", project)
        run(*compose, "up", "-d", "--build", "--wait", "--wait-timeout", "180")
        run(sys.executable, "scripts/smoke.py")
    finally:
        run(*compose, "down", "--volumes")
        run("docker", "image", "rm", project)
