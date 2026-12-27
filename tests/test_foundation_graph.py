"""Exercise the local map lifecycle without requiring Graphify on an NCT host."""
import json
import subprocess
import sys

import pytest

from scripts import foundation_graph as graph


def test_map_is_committed_only_and_failed_refresh_keeps_last_copy(tmp_path, monkeypatch, capsys):
    root = tmp_path / "checkout"
    root.mkdir()
    cache = tmp_path / "cache"
    monkeypatch.setattr(graph, "ROOT", root)
    monkeypatch.setattr(graph, "CACHE", cache)
    monkeypatch.setattr(graph, "MAP", cache / "graph.json")
    monkeypatch.setattr(sys, "argv", ["foundation_graph", "--check"])
    graph.git("init", "-q", "-b", graph.BRANCH)
    names = ["app/main.py", "app/shell_ui.py", "tests/test_ui_contract.py", "tests/js/local.mjs"]
    for name in names + ["app/saved.json", "docs/notes.md"]:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("original")
    graph.git("add", ".")
    commit = ("-c", "user.name=Test", "-c", "user.email=test@example.invalid",
              "-c", "commit.gpgsign=false", "commit", "-qam", "fixture")
    graph.git(*commit)
    (root / "app/main.py").write_text("draft")
    (root / "app/untracked.py").write_text("draft")
    run = subprocess.run

    def simulate(command, **kwargs):
        if command[1:3] != ["-m", "graphify"]:
            return run(command, **kwargs)
        assert "--code-only" in command
        work = kwargs["cwd"]
        assert sorted(p.relative_to(work).as_posix() for p in work.rglob("*") if p.is_file()) == sorted(names)
        assert (work / "app/main.py").read_text() == "original"
        output = work / "graphify-out"
        output.mkdir()
        (output / "graph.json").write_text(json.dumps({
            "graph": {}, "nodes": [{"source_file": name} for name in names], "links": [{}]}))

    monkeypatch.setattr(subprocess, "run", simulate)
    assert graph.main() == 1
    sys.argv.pop()
    assert graph.main() == 0
    assert "Uncommitted code excluded" in capsys.readouterr().out
    previous = graph.MAP.read_bytes()
    sys.argv.append("--check")
    assert graph.main() == 0
    graph.git("restore", "app/main.py")
    (root / "docs/notes.md").write_text("new")
    graph.git(*commit)
    assert graph.main() == 0
    (root / "tests/js/local.mjs").unlink()
    graph.git(*commit)
    assert graph.main() == 1
    sys.argv.pop()

    def fail(command, **kwargs):
        if command[1:3] == ["-m", "graphify"]:
            raise subprocess.CalledProcessError(1, command)
        return run(command, **kwargs)

    monkeypatch.setattr(subprocess, "run", fail)
    with pytest.raises(subprocess.CalledProcessError):
        graph.main()
    assert graph.MAP.read_bytes() == previous
    graph.git("checkout", "-qb", "other")
    with pytest.raises(ValueError, match="checkout"):
        graph.main()
