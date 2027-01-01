"""Read-only comparison with a separately trusted checkpoint. Never authorizes writes."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import sqlite3
import stat
import sys

from app import receipt_protection as policy, retirement_guard as guard
from app.retirement_runtime import runtime_config


def require(ok, message):
    if not ok:
        raise policy.Error(message)


def snapshot(root, db_path):
    # An out-of-band file replacement does not necessarily honor the application lock.
    paths = [root, db_path, *root.glob("*.json"),
             root / ".retirement-guard.lock", root / "events", root / "audit"]
    if os.path.lexists(root / policy.ARTIFACT):
        paths.append(root / policy.ARTIFACT)
    wal, shm, journal = (Path(str(db_path) + suffix) for suffix in ("-wal", "-shm", "-journal"))
    require(not os.path.lexists(journal), "Database journal needs review")
    if os.path.lexists(wal) or os.path.lexists(shm):
        require(all(f.is_file() and not f.is_symlink() for f in (wal, shm)), "Incomplete database journal")
        paths.extend([wal, shm])
    for folder in (root / "events", root / policy.DIRECTORY):
        if os.path.lexists(folder):
            guard._secure_directory(folder)
            paths.extend([folder, *folder.iterdir()])
    result = {}
    for path in paths:
        st = path.lstat()
        require(stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode), "Unsafe history path")
        # SQLite readers can update shared-memory bookkeeping without changing evidence.
        result[path] = (st.st_dev, st.st_ino, st.st_size)
        if path == wal:
            # A normal SQLite read can change WAL ctime without a new commit.
            result[path] += (st.st_mtime_ns,)
        elif path != shm:
            result[path] += (st.st_mtime_ns, st.st_ctime_ns)
    return result


def retirement_history(db, root, p):
    binding = guard._read_binding(root, p)
    water = guard._read_high_water(root, p)
    require(binding and water, "Missing retirement history")
    require(type(guard._read_receipt(root / guard.HIGH_WATER_FILE)["revision"]) is int
            and type(binding["initial_revision"]) is int, "Invalid retirement revision")
    lineage = binding["lineage_id"]
    intent = guard._read_initial_binding_intent(root, p)
    completion = guard._read_initial_binding_completion(root, p)
    restored = guard._read_virgin_restore_intent(root, p)
    require(all(type(item["revision"]) is int for item in (intent, completion, restored) if item),
            "Invalid initial revision")
    if restored:
        require(not completion and restored["lineage_id"] == lineage, "Conflicting restore history")
    else:
        require(intent and completion and intent["lineage_id"] == completion["lineage_id"] == lineage,
                "Incomplete retirement binding")
    actual_lineage, retired = guard._event_receipts(db)
    head = guard._head(actual_lineage, retired)
    require(lineage == actual_lineage and all(water[k] == v for k, v in head.items()),
            "Retirement history differs")
    guard._validate_mirrored_events(root, retired, head["revision"])
    return head, retired


def validate_receipts(before):
    for path in before:
        if path.suffix == ".json":
            require(path.is_file(), "Invalid receipt")
            json.loads(path.read_bytes(), object_pairs_hook=unique)


def require_match(expected, root, p, head, decisions):
    """Use the same independent pin for the preflight and the locked first decision."""
    require(not {"pending", "preparing"}.intersection(p), "Interrupted decision")
    protected = p["contract"] == policy.CONTRACT
    if not protected:
        require(not {"lineage_id", "decisions", "decision_head", "fallback_sha256"}.intersection(p),
                "Unexpected protection state")
    lineage = head["lineage_id"]
    digest = policy._qualification(root, p, lineage)
    require(not protected or p["fallback_sha256"] == digest, "Fallback differs from first hold")
    actual = dict(installation_id=p["installation_id"], data_identity=p["data_identity"],
                  lineage_id=lineage, fallback_sha256=digest, decisions=len(decisions),
                  decision_head=p["decision_head"] if protected else "uninitialized",
                  retirement_revision=head["revision"], retirement_head=head["event_digest"])
    # Compare exact types too. JSON false must never stand in for revision zero.
    require(guard._canonical(actual) == guard._canonical(expected),
            "Installation, fallback or latest history differs from the independent checkpoint")
    return digest


@contextmanager
def locked_history(cfg, db_path, *, exclusive=False):
    """Neither the verifier nor a decision may repair missing storage."""
    import fcntl

    require(cfg.mode == "required", "Independent history is required")
    _, root = guard._separate_paths(db_path.parent, cfg.guard_dir)
    guard._secure_directory(root)
    guard._secure_directory(root / "audit")
    require(db_path.resolve(strict=True) == db_path and db_path.is_file()
            and root.resolve(strict=True) == root, "Unexpected storage path")
    # The existing guard context can create a missing lock. A verifier must not.
    lock = root / ".retirement-guard.lock"
    with os.fdopen(os.open(lock, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as handle:
        info = os.fstat(handle.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                and info.st_nlink == 1 and not info.st_mode & 0o077, "Unsafe history lock")
        fcntl.flock(handle, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH | fcntl.LOCK_NB)
        require(not os.path.lexists(root / guard.HOLD_FILE), "Recovery needs review")
        yield root, (info.st_dev, info.st_ino)


def checked_snapshot(root, db_path, lock_id):
    before = snapshot(root, db_path)
    require(before[root / ".retirement-guard.lock"][:2] == lock_id, "History lock changed")
    validate_receipts(before)
    return before


def verify(expected, db_path=Path("/data/analyzer.db")):
    """Compare a single, stable read. No enrollment, repair or fallback registration."""
    cfg = runtime_config()
    with locked_history(cfg, db_path) as (root, lock_id):
        before = checked_snapshot(root, db_path, lock_id)
        p, latest, decisions = policy.read(root, cfg.data_identity)
        protected = p["contract"] == policy.CONTRACT
        clean = Path(str(db_path) + "-wal") not in before
        with policy.connect_database(db_path, read_only=True, immutable=clean) as db:
            version = db.execute("PRAGMA data_version").fetchone()[0]
            db.execute("BEGIN")
            head, retired = retirement_history(db, root, p)
            policy.verify_database(db, p, latest)
            require_match(expected, root, p, head, decisions)
            db.commit()
            require(db.execute("PRAGMA data_version").fetchone()[0] == version,
                    "Database changed during verification")
        require(snapshot(root, db_path) == before, "Storage changed during verification")
        return {"decisions": len(decisions), "holds": sum(d["action"] == "protect" for d in latest.values()),
                "retirements": len(retired), "initialized": protected}


def unique(items):
    value = dict(items)
    require(len(value) == len(items), "Duplicate checkpoint field")
    return value


if __name__ == "__main__":
    try:
        result = verify(json.load(sys.stdin, object_pairs_hook=unique))
    except (RuntimeError, OSError, ValueError, TypeError, KeyError, sqlite3.Error, RecursionError):
        sys.exit("STOP. Could not verify this installation and its current history. Keep both copies for review.")
    print(json.dumps({"checkpoint_matches": True, **result}))
