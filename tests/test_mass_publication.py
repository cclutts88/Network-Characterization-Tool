"""Exercise the real ASGI handler in a separate, throwaway application process."""
import os
from pathlib import Path
import subprocess
import sys


def test_mass_publication(tmp_path):
    project = Path(__file__).resolve().parents[1]
    env = dict(os.environ, ANALYZER_DATA_DIR=str(tmp_path), NCT_PERSIST_ROOT=str(tmp_path),
               PYTHONPATH=os.pathsep.join((str(project), str(project / "tests"))))
    subprocess.run([sys.executable, "-B", "tests/mass_result_asgi.py"], cwd=project,
                   env=env, check=True, timeout=75)
