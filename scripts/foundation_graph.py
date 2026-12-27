"""Keep a local, code-only Graphify map for the NCT foundation checkout."""
import argparse
from fnmatch import fnmatchcase
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
CACHE = Path(os.environ.get("LOCALAPPDATA") or Path.home() / ".cache") / "NCT" / "Graphify"
MAP = CACHE / "graph.json"
BRANCH = "foundation/evidence-engine-v2"
EXTENSIONS = ("py", "js", "cjs", "mjs", "sh", "ps1")
SOURCES = [f"{folder}/*.{ext}" for folder in ("app", "scripts", "tests")
           for ext in EXTENSIONS]


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT)


def revision():
    if git("branch", "--show-current").decode().strip() != BRANCH:
        raise ValueError(f"Use the {BRANCH} checkout.")
    commit = git("rev-parse", "HEAD").decode().strip()
    # git ls-tree takes directory prefixes rather than wildcard pathspecs.
    files = git("ls-tree", "-r", "-z", commit, "--", "app", "scripts", "tests")
    suffixes = tuple(("." + e).encode() for e in EXTENSIONS)
    rows = [r for r in files.split(b"\0") if r.endswith(suffixes)]
    names = [r.split(b"\t", 1)[1].decode() for r in rows]
    patterns = [p for p in SOURCES if any(fnmatchcase(f, p) for f in names)]
    return commit, hashlib.sha256(b"\0".join(rows)).hexdigest(), patterns


def refresh(commit, key, patterns):
    CACHE.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=CACHE) as temp:
        root = Path(temp)
        archive = root / "source.zip"
        if not patterns:
            raise ValueError("No matching code.")
        git("archive", "--format=zip", "-o", str(archive), commit, "--", *patterns)
        with ZipFile(archive) as z:
            z.extractall(root)
        archive.unlink()
        subprocess.run([sys.executable, "-m", "graphify", "extract", ".", "--code-only",
                        "--max-workers", "3"], cwd=root, check=True,
                       env={**os.environ, "PYTHONUTF8": "1"})
        output = root / "graphify-out" / "graph.json"
        graph = json.loads(output.read_bytes())
        paths = {str(node.get("source_file")).replace("\\", "/") for node in graph["nodes"]}
        if not graph["links"] or not {"app/main.py", "app/shell_ui.py", "tests/test_ui_contract.py"} <= paths:
            raise ValueError("Missing core sources or connections. Keeping previous graph.")
        graph["graph"].update(nct_revision=commit, nct_sources=key)
        output.write_text(json.dumps(graph, ensure_ascii=False), encoding="utf-8")
        if revision() != (commit, key, patterns):
            raise ValueError("Checkout changed during refresh. Run again.")
        output.replace(MAP)
        return graph


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Report stale or missing data without rebuilding")
    mode.add_argument("--force", action="store_true", help="Rebuild even if source files match")
    parser.add_argument("--explain", metavar="NAME", help="Show connections for a symbol")
    args = parser.parse_args()
    commit, key, patterns = revision()
    try:
        graph = json.loads(MAP.read_bytes())
        current = (isinstance(graph, dict) and isinstance(graph.get("graph"), dict)
                   and graph["graph"].get("nct_sources") == key
                   and graph.get("nodes") and graph.get("links"))
    except (FileNotFoundError, ValueError):
        current = False
    if not current or args.force:
        if args.check:
            print("Missing or stale Graphify map. Run again without --check.")
            return 1
        graph = refresh(commit, key, patterns)
    print(f"Graphify {graph['graph']['nct_revision'][:9]} matches committed source at {commit[:9]}. "
          f"{len(graph['nodes'])} nodes and {len(graph['links'])} links.\n{MAP}", flush=True)
    if git("status", "--porcelain", "--untracked-files=all", "--", *SOURCES):
        print("Uncommitted code excluded. Inspect the working changes separately.")
    if args.explain:
        subprocess.run([sys.executable, "-m", "graphify", "explain", args.explain,
                        "--graph", str(MAP)], cwd=CACHE, check=True, env={**os.environ, "PYTHONUTF8": "1"})
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, KeyError, OSError, subprocess.CalledProcessError) as error:
        sys.exit(f"Graphify unavailable. Use direct source review. {error}")
