from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
from itertools import combinations
import json
from pathlib import Path
import re
import sqlite3
import tempfile
import uuid

from app.build_info import APP_VERSION, BUILD_COMMIT, BUILD_ID
from app.database import connect_database


SCHEMA_CONTRACT_VERSION = 19
WRITABLE_SCHEMA_VERSION = 19
READABLE_SCHEMA_VERSIONS = tuple(range(1, WRITABLE_SCHEMA_VERSION + 1))
DATA_LAYOUT_CONTRACT = "nct-data-layout-v1"
LEGACY_MIGRATION_ID = "nct-foundation-data-contract-v1"
WORK_COORDINATION_MIGRATION_ID = "nct-work-coordination-v2"
SCHEDULED_WORK_MIGRATION_ID = "nct-scheduled-occurrences-v3"
DEVICE_CONTACT_MIGRATION_ID = "nct-device-contact-fencing-v4"
MISSION_ENVIRONMENT_MIGRATION_ID = "nct-mission-environment-v5"
VLAN_EVIDENCE_MIGRATION_ID = "nct-scoped-vlan-evidence-v6"
ARKIME_RUNTIME_MIGRATION_ID = "nct-arkime-and-runtime-schema-v7"
HISTORY_RULES_MIGRATION_ID = "nct-scan-history-rules-v8"
EVIDENCE_RETIREMENT_MIGRATION_ID = "nct-evidence-retirement-v9"
SCOPED_HOSTNAMES_MIGRATION_ID = "nct-scoped-hostname-decisions-v10"
MAP_CAPTURE_MIGRATION_ID = "nct-map-capture-placement-v11"
MANUAL_HOSTNAMES_MIGRATION_ID = "nct-scoped-manual-hostnames-v12"
HOSTNAME_NETWORK_MIGRATION_ID = "nct-hostname-network-evidence-v13"
VYOS_LEASE_MIGRATION_ID = "nct-vyos-lease-import-v14"
SHORT_DNS_MIGRATION_ID = "nct-short-hostname-dns-review-v15"
VYOS_ARP_MIGRATION_ID = "nct-vyos-arp-snapshot-v16"
INDIVIDUAL_ACCESS_MIGRATION_ID = "nct-individual-access-v17"
CUSTOM_ROLES_MIGRATION_ID = "nct-custom-roles-v18"
MIGRATION_ID = "nct-network-limits-v19"
MIGRATION_PLAN = (
    LEGACY_MIGRATION_ID,
    WORK_COORDINATION_MIGRATION_ID,
    SCHEDULED_WORK_MIGRATION_ID,
    DEVICE_CONTACT_MIGRATION_ID,
    MISSION_ENVIRONMENT_MIGRATION_ID,
    VLAN_EVIDENCE_MIGRATION_ID,
    ARKIME_RUNTIME_MIGRATION_ID,
    HISTORY_RULES_MIGRATION_ID,
    EVIDENCE_RETIREMENT_MIGRATION_ID,
    SCOPED_HOSTNAMES_MIGRATION_ID,
    MAP_CAPTURE_MIGRATION_ID,
    MANUAL_HOSTNAMES_MIGRATION_ID,
    HOSTNAME_NETWORK_MIGRATION_ID,
    VYOS_LEASE_MIGRATION_ID,
    SHORT_DNS_MIGRATION_ID,
    VYOS_ARP_MIGRATION_ID,
    INDIVIDUAL_ACCESS_MIGRATION_ID,
    CUSTOM_ROLES_MIGRATION_ID,
    MIGRATION_ID,
)

# Exact version-4 Range images that may have created or subsequently opened the
# phase2 schema accepted by the phase3 replacement package.
SUPPORTED_V4_RANGE_BUILDS = (
    (
        "0.16.0-range-test-20261013-phase2-r3",
        "a4256d6f7fdd1bc02e465fbe57f9d738515a2960",
    ),
    (
        "0.16.0-range-test-20261013-phase2-r4",
        "99d8e03b826c05a719d541923a66cf3f5b597224",
    ),
    (
        "0.16.0-range-test-20261013-phase2-r5",
        "46fbf1d93dfe7bb53f89db931d423a91b3fba5ab",
    ),
)

# Exact version-5 Range image that may have created and opened the phase3
# schema accepted by the phase4 replacement package.
SUPPORTED_V5_RANGE_BUILDS = (
    (
        "0.16.0-range-test-20261013-phase3-r3",
        "f6ba1ad4a754b904511e3d726110d6fc35b9f237",
    ),
)

# Exact version-6 Range image currently installed after the reviewed phase4
# retained-data upgrade. Newer packages may open this source only when its full
# saved contract, fingerprint and completed six-row ledger remain exact.
SUPPORTED_V6_RANGE_BUILDS = (
    (
        "0.16.0-range-test-20261019-phase4-r5",
        "b908834cb60327a640e9987fddff036c4df9fb75",
    ),
)

SUPPORTED_V6_SCHEMA_FINGERPRINTS = {
    SUPPORTED_V6_RANGE_BUILDS[0]:
        "b4f07fa059e889cd80af945187fdb81af1b5812e9d41b3eabf4c8e32e33dafeb",
}

# Exact schema produced when the approved phase4-r5 database is opened and all
# reviewed Arkime/runtime schema initializers complete under the phase5 image.
EXPECTED_V7_UPGRADE_SCHEMA_FINGERPRINT = (
    "9a1b37879a947a58af82c04447f80b7f4a5cd59bfd48fa24655b983bbb1e9d2e"
)

_LEGACY_V4_LATE_SCHEMA_GROUPS = (
    frozenset({"searchsploit_query_cache", "searchsploit_query_cache_updated"}),
    frozenset({"artifact_backfill"}),
    frozenset({"artifact_compaction_journal"}),
)
_LEGACY_V4_LATE_SCHEMA_ROWS = {
    "searchsploit_query_cache": (
        "table",
        "searchsploit_query_cache",
        "searchsploit_query_cache",
        """CREATE TABLE searchsploit_query_cache (
               provider_key TEXT NOT NULL,
               query TEXT NOT NULL,
               candidates_json TEXT NOT NULL,
               updated_at TEXT NOT NULL,
               PRIMARY KEY (provider_key, query)
           )""",
    ),
    "searchsploit_query_cache_updated": (
        "index",
        "searchsploit_query_cache_updated",
        "searchsploit_query_cache",
        "CREATE INDEX searchsploit_query_cache_updated ON searchsploit_query_cache(updated_at)",
    ),
    "artifact_backfill": (
        "table",
        "artifact_backfill",
        "artifact_backfill",
        """CREATE TABLE artifact_backfill (
               source_key TEXT PRIMARY KEY,
               fingerprint TEXT NOT NULL,
               sha256 TEXT NOT NULL
           )""",
    ),
    "artifact_compaction_journal": (
        "table",
        "artifact_compaction_journal",
        "artifact_compaction_journal",
        """CREATE TABLE artifact_compaction_journal (
               compaction_id TEXT NOT NULL,
               item_id TEXT PRIMARY KEY,
               source_path TEXT NOT NULL,
               canonical_path TEXT NOT NULL,
               recovery_path TEXT NOT NULL,
               sha256 TEXT NOT NULL,
               size_bytes INTEGER NOT NULL,
               source_fingerprint_json TEXT NOT NULL,
               canonical_fingerprint_json TEXT NOT NULL,
               state TEXT NOT NULL,
               detail TEXT,
               updated_at TEXT NOT NULL
           )""",
    ),
}


class SchemaCompatibilityError(RuntimeError):
    pass


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _canonical(value: object) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")


def _digest(value: object) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def migration_plan_digest(
    migration_ids: tuple[str, ...] | None = None,
) -> str:
    migration_ids = MIGRATION_PLAN if migration_ids is None else migration_ids
    return _digest({"migration_ids": list(migration_ids)})


def image_schema_contract() -> dict[str, object]:
    """Return the compatibility statement owned by this exact application image."""
    body: dict[str, object] = {
        "schema_contract_version": SCHEMA_CONTRACT_VERSION,
        "application_version": APP_VERSION,
        "build_id": BUILD_ID,
        "build_commit": BUILD_COMMIT,
        "readable_schema_versions": list(READABLE_SCHEMA_VERSIONS),
        "writable_schema_version": WRITABLE_SCHEMA_VERSION,
        "data_layout_contract": DATA_LAYOUT_CONTRACT,
        "migration_ids": list(MIGRATION_PLAN),
        "migration_plan_digest": migration_plan_digest(),
        "direct_rollback_rule": (
            "The current data schema must be both readable and writable by the old image; "
            "the data-layout contract and completed migration-plan digest must match exactly."
        ),
    }
    return {**body, "contract_digest": _digest(body)}


def _schema_rows(connection: sqlite3.Connection) -> list[tuple]:
    rows = connection.execute(
        """SELECT type, name, tbl_name, COALESCE(sql, '')
             FROM sqlite_master
            WHERE name NOT LIKE 'sqlite_%'
            ORDER BY type, name, tbl_name, sql"""
    ).fetchall()
    return [tuple(row) for row in rows]


def schema_fingerprint(
    connection: sqlite3.Connection,
    *,
    excluded_names: frozenset[str] = frozenset(),
) -> str:
    rows = [row for row in _schema_rows(connection) if row[1] not in excluded_names]
    return _digest([list(row) for row in rows])


def _normalized_sql(value: str) -> str:
    normalized = " ".join(str(value).split())
    normalized = re.sub(r"\s*([(),])\s*", r"\1", normalized)
    return normalized.casefold()


def _matches_exact_v6_vlan_schema(
    connection: sqlite3.Connection, *, base_fingerprint: str | None,
) -> bool:
    """Recognize only the reviewed v6 VLAN objects above an exact sealed base."""
    from app.device_vlan_observations import (
        DEVICE_VLAN_SCHEMA_OBJECTS,
        create_device_vlan_schema,
    )

    if base_fingerprint is not None and schema_fingerprint(
        connection, excluded_names=DEVICE_VLAN_SCHEMA_OBJECTS
    ) != base_fingerprint:
        return False
    actual = {
        row[1]: row for row in _schema_rows(connection)
        if row[1] in DEVICE_VLAN_SCHEMA_OBJECTS
    }
    if set(actual) != set(DEVICE_VLAN_SCHEMA_OBJECTS):
        return False
    with tempfile.TemporaryDirectory(prefix="nct-v6-schema-") as directory:
        expected_path = Path(directory) / "expected.db"
        with connect_database(expected_path) as expected_db:
            create_device_vlan_schema(expected_db)
            expected = {
                row[1]: row for row in _schema_rows(expected_db)
                if row[1] in DEVICE_VLAN_SCHEMA_OBJECTS
            }
    if set(expected) != set(DEVICE_VLAN_SCHEMA_OBJECTS):
        raise RuntimeError("The image-owned v6 VLAN schema definition is incomplete")
    return all(
        actual[name][:3] == expected[name][:3]
        and _normalized_sql(actual[name][3]) == _normalized_sql(expected[name][3])
        for name in DEVICE_VLAN_SCHEMA_OBJECTS
    )


def _matches_exact_v7_runtime_schema(
    connection: sqlite3.Connection, *, base_fingerprint: str | None,
) -> bool:
    """Recognize the exact reviewed Arkime/runtime schema above a sealed base."""
    from app.arkime_connector import init_arkime_connector_storage
    from app.arkime_evidence import init_arkime_evidence_storage
    from app.arkime_history import init_arkime_history_storage
    from app.arkime_summary import init_arkime_summary_storage

    with tempfile.TemporaryDirectory(prefix="nct-v7-schema-") as directory:
        expected_path = Path(directory) / "expected.db"
        init_arkime_evidence_storage(expected_path)
        init_arkime_summary_storage(expected_path)
        init_arkime_connector_storage(expected_path)
        init_arkime_history_storage(expected_path)
        with connect_database(expected_path, read_only=True) as expected_db:
            expected = {
                row[1]: row for row in _schema_rows(expected_db)
                if row[1].startswith("arkime_")
            }
    expected_names = frozenset(expected)
    if not expected_names:
        raise RuntimeError("The image-owned v7 runtime schema definition is empty")
    if base_fingerprint is not None and schema_fingerprint(
        connection, excluded_names=expected_names
    ) != base_fingerprint:
        return False
    actual = {
        row[1]: row for row in _schema_rows(connection)
        if row[1] in expected_names
    }
    if set(actual) != set(expected):
        return False
    return all(
        actual[name][:3] == expected[name][:3]
        and _normalized_sql(actual[name][3]) == _normalized_sql(expected[name][3])
        for name in expected_names
    )


def _matches_exact_v9_retirement_schema(
    connection: sqlite3.Connection, *, base_fingerprint: str | None,
) -> bool:
    """Recognize only the image-owned retirement ledger above a sealed base."""
    from app.evidence_retirement import (
        EVIDENCE_RETIREMENT_SCHEMA_OBJECTS,
        init_evidence_retirement_storage,
    )

    if base_fingerprint is not None and schema_fingerprint(
        connection, excluded_names=EVIDENCE_RETIREMENT_SCHEMA_OBJECTS,
    ) != base_fingerprint:
        return False
    actual = {
        row[1]: row for row in _schema_rows(connection)
        if row[1] in EVIDENCE_RETIREMENT_SCHEMA_OBJECTS
    }
    if set(actual) != set(EVIDENCE_RETIREMENT_SCHEMA_OBJECTS):
        return False
    with tempfile.TemporaryDirectory(prefix="nct-v9-schema-") as directory:
        expected_path = Path(directory) / "expected.db"
        init_evidence_retirement_storage(expected_path)
        with connect_database(expected_path, read_only=True) as expected_db:
            expected = {
                row[1]: row for row in _schema_rows(expected_db)
                if row[1] in EVIDENCE_RETIREMENT_SCHEMA_OBJECTS
            }
    if set(expected) != set(EVIDENCE_RETIREMENT_SCHEMA_OBJECTS):
        raise RuntimeError("The image-owned v9 retirement schema is incomplete")
    return all(
        actual[name][:3] == expected[name][:3]
        and _normalized_sql(actual[name][3]) == _normalized_sql(expected[name][3])
        for name in EVIDENCE_RETIREMENT_SCHEMA_OBJECTS
    )


def _matches_exact_legacy_v4_late_schema(
    connection: sqlite3.Connection,
    recorded_fingerprint: str,
) -> bool:
    """Recognize only complete phase2 schema groups created after v4 was sealed."""
    by_name = {row[1]: row for row in _schema_rows(connection)}
    complete_groups: list[frozenset[str]] = []
    for group in _LEGACY_V4_LATE_SCHEMA_GROUPS:
        present = group.intersection(by_name)
        if present and present != group:
            return False
        if not present:
            continue
        for name in group:
            actual = by_name[name]
            expected = _LEGACY_V4_LATE_SCHEMA_ROWS[name]
            if actual[:3] != expected[:3]:
                return False
            if _normalized_sql(actual[3]) != _normalized_sql(expected[3]):
                return False
        complete_groups.append(group)

    for group_count in range(1, len(complete_groups) + 1):
        for selected in combinations(complete_groups, group_count):
            excluded = frozenset().union(*selected)
            if schema_fingerprint(
                connection, excluded_names=excluded
            ) == recorded_fingerprint:
                return True
    return False


def schema_upgrade_preflight(
    db_path: Path,
    *,
    expected_build_id: str,
    expected_build_commit: str,
    required_source_version: int | None = None,
) -> dict[str, object]:
    """Read-only proof that a supported saved database is safe to upgrade."""
    if not db_path.is_file():
        raise SchemaCompatibilityError("The saved NCT database was not found.")
    wal_path = db_path.with_name(f"{db_path.name}-wal")
    if wal_path.exists() and wal_path.stat().st_size:
        raise SchemaCompatibilityError(
            "The stopped database still has uncheckpointed WAL data."
        )
    connection = connect_database(db_path, read_only=True, immutable=True)
    try:
        integrity = connection.execute("PRAGMA integrity_check").fetchone()[0]
        foreign_key_errors = [list(row) for row in connection.execute("PRAGMA foreign_key_check")]
        if integrity != "ok" or foreign_key_errors:
            raise SchemaCompatibilityError(
                "The saved database failed integrity or foreign-key validation."
            )
        state = connection.execute(
            """SELECT schema_contract_version, schema_version, data_layout_contract,
                      migration_plan_digest, schema_fingerprint,
                      originating_build_id, originating_build_commit
                 FROM nct_schema_state WHERE singleton = 1"""
        ).fetchone()
        if state is None:
            raise SchemaCompatibilityError("The saved schema state is missing.")
        (
            contract_version,
            schema_version,
            layout,
            plan_digest,
            recorded,
            build_id,
            build_commit,
        ) = state
        contract_version = int(contract_version)
        schema_version = int(schema_version)
        if (
            required_source_version is not None
            and schema_version != required_source_version
        ):
            bridge = (
                " Use the exact Phase 4 bridge package first, then run this upgrade again."
                if required_source_version == 6 and schema_version == 5
                else ""
            )
            raise SchemaCompatibilityError(
                f"This replacement package requires exact schema version {required_source_version}; "
                f"the saved data is version {schema_version}.{bridge}"
            )
        if contract_version != schema_version or schema_version not in (4, 5, 6):
            raise SchemaCompatibilityError(
                "This replacement package requires an exact supported version 4, 5 or 6 schema."
            )
        if layout != DATA_LAYOUT_CONTRACT or not recorded:
            raise SchemaCompatibilityError(
                "The saved evidence layout or schema fingerprint is not compatible."
            )
        expected_plan_digest = migration_plan_digest(MIGRATION_PLAN[:schema_version])
        if plan_digest != expected_plan_digest:
            raise SchemaCompatibilityError(
                f"The saved version {schema_version} migration plan does not match the supported lineage."
            )
        supported_builds = {
            4: SUPPORTED_V4_RANGE_BUILDS,
            5: SUPPORTED_V5_RANGE_BUILDS,
            6: SUPPORTED_V6_RANGE_BUILDS,
        }[schema_version]
        running_origin = (expected_build_id, expected_build_commit)
        schema_origin = (build_id, build_commit)
        if running_origin not in supported_builds:
            raise SchemaCompatibilityError(
                f"The retained running build is not a supported version {schema_version} Range source."
            )
        if schema_origin not in supported_builds:
            raise SchemaCompatibilityError(
                f"The saved schema origin is not a supported version {schema_version} Range source."
            )
        live = schema_fingerprint(connection)
        if schema_version == 6 and live != SUPPORTED_V6_SCHEMA_FINGERPRINTS[schema_origin]:
            raise SchemaCompatibilityError(
                "The saved schema differs from version 6 in an unrecognized way."
            )
        compatibility = f"recorded-fingerprint-match-v{schema_version}"
        if live != recorded:
            if schema_version != 4 or not _matches_exact_legacy_v4_late_schema(
                connection, recorded
            ):
                raise SchemaCompatibilityError(
                    f"The saved schema differs from version {schema_version} in an unrecognized way."
                )
            compatibility = "exact-known-phase2-late-schema"

        ledger = connection.execute(
            """SELECT migration_id, target_schema_version, status,
                      after_schema_fingerprint, originating_build_id,
                      originating_build_commit
                 FROM nct_schema_migrations ORDER BY target_schema_version, migration_id"""
        ).fetchall()
        expected_ids = MIGRATION_PLAN[:schema_version]
        if len(ledger) != len(expected_ids):
            raise SchemaCompatibilityError(
                f"The saved version {schema_version} migration ledger is incomplete or contains extra entries."
            )
        by_id = {row[0]: row for row in ledger}
        for target, migration_id in enumerate(expected_ids, start=1):
            row = by_id.get(migration_id)
            if (
                row is None
                or int(row[1]) != target
                or row[2] != "completed"
                or not row[3]
                or (target == schema_version and row[3] != recorded)
                or (
                    target == schema_version
                    and (row[4] != build_id or row[5] != build_commit)
                )
            ):
                raise SchemaCompatibilityError(
                    f"The saved version {schema_version} migration ledger is incomplete or inconsistent."
                )

        known_late_names = set(_LEGACY_V4_LATE_SCHEMA_ROWS)
        present_late_names = sorted(
            row[1] for row in _schema_rows(connection) if row[1] in known_late_names
        )
        return {
            "status": "pass",
            "compatibility": compatibility,
            "schema_contract_version": contract_version,
            "schema_version": schema_version,
            "data_layout_contract": layout,
            "migration_plan_digest": plan_digest,
            "recorded_schema_fingerprint": recorded,
            "live_schema_fingerprint": live,
            "originating_build_id": build_id,
            "originating_build_commit": build_commit,
            "retained_running_build_id": expected_build_id,
            "retained_running_build_commit": expected_build_commit,
            "known_late_schema_objects": present_late_names,
            "migration_ids": [row[0] for row in ledger],
            "integrity": integrity,
            "foreign_key_errors": foreign_key_errors,
        }
    except sqlite3.Error as exc:
        raise SchemaCompatibilityError(
            f"The saved database could not be audited: {exc}"
        ) from exc
    finally:
        connection.close()


def _ensure_storage(connection: sqlite3.Connection) -> None:
    connection.executescript(
        """
        CREATE TABLE IF NOT EXISTS nct_schema_state (
            singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
            schema_contract_version INTEGER NOT NULL,
            schema_version INTEGER NOT NULL,
            data_layout_contract TEXT NOT NULL,
            migration_plan_digest TEXT NOT NULL,
            schema_fingerprint TEXT,
            originating_build_id TEXT NOT NULL,
            originating_build_commit TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS nct_schema_migrations (
            migration_id TEXT PRIMARY KEY,
            target_schema_version INTEGER NOT NULL,
            originating_build_id TEXT NOT NULL,
            originating_build_commit TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('started', 'completed', 'failed')),
            attempts INTEGER NOT NULL CHECK(attempts >= 1),
            first_started_at TEXT NOT NULL,
            last_started_at TEXT NOT NULL,
            completed_at TEXT,
            before_schema_fingerprint TEXT NOT NULL,
            after_schema_fingerprint TEXT,
            error_summary TEXT
        );
        """
    )


@dataclass(frozen=True)
class MigrationAttempt:
    migration_id: str
    target_schema_version: int
    attempt: int


HISTORY_TRIGGER_NAMES = frozenset({"scan_history_membership_group_insert", "scan_history_membership_group_delete"})
HISTORY_INTENT_DDL = """CREATE TABLE nct_schema_migration_intents (
    migration_id TEXT PRIMARY KEY, plan_digest TEXT NOT NULL,
    source_schema_fingerprint TEXT NOT NULL, source_history_json TEXT NOT NULL,
    source_ledger_json TEXT NOT NULL, base_schema_fingerprint TEXT NOT NULL
)"""


def _history_pair(connection):
    return {row[1]: row[3] for row in _schema_rows(connection) if row[1] in HISTORY_TRIGGER_NAMES}


def _history_target():
    value = json.loads(Path(__file__).with_name("scan_history_v8_triggers.json").read_text())
    if set(value) != HISTORY_TRIGGER_NAMES:
        raise RuntimeError("The image-owned history migration target is incomplete")
    return value


def _history_prior_ledger(connection):
    return [list(row) for row in connection.execute("SELECT * FROM nct_schema_migrations WHERE target_schema_version <= 7 ORDER BY target_schema_version,migration_id")]


def _validate_history_intent(connection, recorded):
    row = connection.execute("SELECT plan_digest,source_schema_fingerprint,source_history_json,source_ledger_json,base_schema_fingerprint FROM nct_schema_migration_intents WHERE migration_id=?", (HISTORY_RULES_MIGRATION_ID,)).fetchone()
    sql = connection.execute("SELECT sql FROM sqlite_master WHERE name='nct_schema_migration_intents'").fetchone()
    if not sql or _normalized_sql(sql[0]) != _normalized_sql(HISTORY_INTENT_DDL) or connection.execute("SELECT COUNT(*) FROM nct_schema_migration_intents").fetchone()[0] != 1:
        raise SchemaCompatibilityError("The history migration intent schema or ownership changed")
    if row is None or row[0] != migration_plan_digest() or row[1] != recorded or json.loads(row[3]) != _history_prior_ledger(connection):
        raise SchemaCompatibilityError("The history migration intent or prior ledger changed")
    source_pair = json.loads(row[2])
    if set(source_pair) != HISTORY_TRIGGER_NAMES:
        raise SchemaCompatibilityError("The original history migration pair is incomplete")
    original_rows = [list(item[:3]) + [source_pair.get(item[1], item[3])] for item in _schema_rows(connection) if item[1] != "nct_schema_migration_intents"]
    if _digest(original_rows) != recorded:
        raise SchemaCompatibilityError("The migration intent no longer reconstructs the sealed source")
    if _history_pair(connection) not in (source_pair, _history_target()):
        raise SchemaCompatibilityError("History rules are not an exact recorded source or target pair")
    if schema_fingerprint(connection, excluded_names=HISTORY_TRIGGER_NAMES) != row[4]:
        raise SchemaCompatibilityError("Unrelated schema changed during the history migration")


def _begin_history_rules(connection, contract, plan_digest, recorded):
    if contract != 7 or plan_digest != migration_plan_digest(MIGRATION_PLAN[:7]) or not recorded:
        raise SchemaCompatibilityError("Version 7 history migration source contract is inconsistent")
    ledger = connection.execute("SELECT migration_id,target_schema_version,status,after_schema_fingerprint FROM nct_schema_migrations WHERE target_schema_version<=7 ORDER BY target_schema_version,migration_id").fetchall()
    if len(ledger) != 7 or any(tuple(row[:3]) != (identity, target, "completed") or not row[3] for target, (identity, row) in enumerate(zip(MIGRATION_PLAN[:7], ledger), 1)) or ledger[-1][3] != recorded:
        raise SchemaCompatibilityError("Version 7 history migration requires its exact completed ledger")
    pending = connection.execute("SELECT migration_id,target_schema_version,status,before_schema_fingerprint,after_schema_fingerprint,error_summary,completed_at,attempts FROM nct_schema_migrations WHERE target_schema_version>7").fetchall()
    if pending:
        if len(pending) != 1 or pending[0][0] != HISTORY_RULES_MIGRATION_ID or pending[0][1] != 8 or pending[0][2] not in {"started", "failed"} or pending[0][3] != recorded:
            raise SchemaCompatibilityError("The history migration ledger is inconsistent")
        item = pending[0]
        if item[6] is not None or item[7] < 1 or (item[2] == "started" and (item[4] is not None or item[5] is not None)) or (item[2] == "failed" and (item[4] != schema_fingerprint(connection) or not item[5])):
            raise SchemaCompatibilityError("The history migration retry status is inconsistent")
        _validate_history_intent(connection, recorded)
        return
    if schema_fingerprint(connection) != recorded:
        raise SchemaCompatibilityError("The saved schema fingerprint does not match the live database")
    pair = _history_pair(connection)
    if set(pair) != HISTORY_TRIGGER_NAMES:
        raise SchemaCompatibilityError("The source history rules are incomplete")
    connection.execute(HISTORY_INTENT_DDL)
    connection.execute("INSERT INTO nct_schema_migration_intents VALUES (?,?,?,?,?,?)", (HISTORY_RULES_MIGRATION_ID, migration_plan_digest(), recorded, json.dumps(pair, sort_keys=True), json.dumps(_history_prior_ledger(connection)), schema_fingerprint(connection, excluded_names=HISTORY_TRIGGER_NAMES)))


def _validate_additive_migration_source(
    db: sqlite3.Connection, source_version: int, contract_version: int, plan_digest: str,
) -> None:
    prior_migrations = MIGRATION_PLAN[:source_version]
    next_migration = MIGRATION_PLAN[source_version]
    recorded = db.execute('SELECT schema_fingerprint FROM nct_schema_state WHERE singleton=1').fetchone()[0]
    if (contract_version != source_version or plan_digest != migration_plan_digest(prior_migrations)
            or not recorded or schema_fingerprint(db) != recorded):
        raise SchemaCompatibilityError(f'This migration requires a sealed version {source_version} schema.')
    ledger = {
        row[0]: row[1:] for row in db.execute('''
            SELECT migration_id, target_schema_version, status, attempts,
                   before_schema_fingerprint, after_schema_fingerprint, completed_at, error_summary
            FROM nct_schema_migrations
        ''')
    }
    pending = ledger.pop(next_migration, None)
    if set(ledger) != set(prior_migrations) or any(
        ledger[migration][:2] != (target, 'completed') or not ledger[migration][4]
        for target, migration in enumerate(prior_migrations, 1)
    ) or ledger[prior_migrations[-1]][4] != recorded:
        raise SchemaCompatibilityError(f'The saved version {source_version} migration ledger is inconsistent.')
    if pending is not None:
        version, status, attempts, before, after, completed, error = pending
        valid_status = (status == 'started' and after is None and error is None) or (
            status == 'failed' and after == recorded and bool(error)
        )
        if version != source_version + 1 or attempts < 1 or before != recorded or completed is not None or not valid_status:
            raise SchemaCompatibilityError('The additive schema migration is not exactly resumable.')


def begin_schema_migration(db_path: Path) -> MigrationAttempt | None:
    """Start or resume the image-owned migration before other schema writers run."""
    now = _utc_now()
    with connect_database(db_path) as connection:
        _ensure_storage(connection)
        state = connection.execute(
            """SELECT schema_contract_version, schema_version, data_layout_contract,
                      migration_plan_digest
                 FROM nct_schema_state WHERE singleton = 1"""
        ).fetchone()
        if state is not None:
            contract_version, schema_version, layout, plan_digest = state
            if int(contract_version) > SCHEMA_CONTRACT_VERSION:
                raise SchemaCompatibilityError(
                    "The saved schema contract is newer than this image supports."
                )
            if int(schema_version) not in READABLE_SCHEMA_VERSIONS and int(schema_version) != 0:
                raise SchemaCompatibilityError(
                    "The saved data schema is not readable by this image."
                )
            if int(schema_version) == WRITABLE_SCHEMA_VERSION:
                from app.scan_limits import verify_layout
                try:
                    verify_layout(connection, layout)
                except (ValueError, RuntimeError, sqlite3.Error) as exc:
                    raise SchemaCompatibilityError("The saved evidence layout or scan limits cannot be verified.") from exc
            elif layout != DATA_LAYOUT_CONTRACT:
                raise SchemaCompatibilityError(
                    "The saved evidence layout is not compatible with this image."
                )
            if int(schema_version) == 0:
                pending = connection.execute(
                    """SELECT migration_id, status FROM nct_schema_migrations
                         WHERE status IN ('started', 'failed')
                         ORDER BY last_started_at DESC LIMIT 1"""
                ).fetchone()
                if pending is None:
                    raise SchemaCompatibilityError(
                        "The bootstrap schema state has no resumable migration."
                    )
            elif int(schema_version) == WRITABLE_SCHEMA_VERSION:
                if int(contract_version) != WRITABLE_SCHEMA_VERSION:
                    raise SchemaCompatibilityError("The saved schema contract and version are inconsistent")
                if plan_digest != migration_plan_digest():
                    raise SchemaCompatibilityError(
                        "The saved migration plan does not match this image."
                    )
                live_fingerprint = schema_fingerprint(connection)
                recorded = connection.execute(
                    "SELECT schema_fingerprint FROM nct_schema_state WHERE singleton = 1"
                ).fetchone()[0]
                ledger = connection.execute(
                    """SELECT migration_id, target_schema_version, status,
                              after_schema_fingerprint
                         FROM nct_schema_migrations ORDER BY migration_id"""
                ).fetchall()
                if not recorded or recorded != live_fingerprint:
                    raise SchemaCompatibilityError(
                        "The saved schema fingerprint does not match the live database."
                    )
                by_id = {row[0]: row for row in ledger}
                unknown = [row for row in ledger if row[0] not in MIGRATION_PLAN]
                unfinished = [row for row in ledger if row[2] == "started"]
                expected = {
                    migration_id: (index, "completed")
                    for index, migration_id in enumerate(MIGRATION_PLAN, start=1)
                }
                ledger_valid = len(by_id) == len(MIGRATION_PLAN)
                for migration_id, (target, status) in expected.items():
                    row = by_id.get(migration_id)
                    ledger_valid = ledger_valid and row is not None and (
                        row[1] == target
                        and row[2] == status
                        and bool(row[3])
                    )
                current = by_id.get(MIGRATION_ID)
                if current is None or current[3] != recorded:
                    ledger_valid = False
                if not ledger_valid or unknown or unfinished:
                    raise SchemaCompatibilityError(
                        "The saved migration ledger is incomplete or inconsistent."
                    )
                return None
            elif int(schema_version) == 7:
                recorded = connection.execute(
                    "SELECT schema_fingerprint FROM nct_schema_state WHERE singleton=1"
                ).fetchone()[0]
                existing_intent = connection.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' "
                    "AND name='nct_schema_migration_intents'"
                ).fetchone()
                if (
                    not recorded
                    or (
                        existing_intent is None
                        and schema_fingerprint(connection) != recorded
                    )
                ):
                    raise SchemaCompatibilityError(
                        "The saved schema fingerprint does not match the live database."
                    )
                if SCHEMA_CONTRACT_VERSION >= 9:
                    raise SchemaCompatibilityError(
                        "Use the exact version 8 bridge before starting version 9."
                    )
                connection.execute("BEGIN IMMEDIATE")
                _begin_history_rules(connection, int(contract_version), plan_digest, recorded)
            elif int(schema_version) == 8:
                if int(contract_version) != 8:
                    raise SchemaCompatibilityError(
                        "The saved version 8 schema contract is inconsistent."
                    )
                if plan_digest != migration_plan_digest(MIGRATION_PLAN[:8]):
                    raise SchemaCompatibilityError(
                        "The saved version 8 migration plan does not match this image."
                    )
                recorded = connection.execute(
                    "SELECT schema_fingerprint FROM nct_schema_state WHERE singleton=1"
                ).fetchone()[0]
                live_fingerprint = schema_fingerprint(connection)
                rows = connection.execute(
                    """SELECT migration_id,target_schema_version,status,attempts,
                              before_schema_fingerprint,after_schema_fingerprint,
                              completed_at,error_summary
                         FROM nct_schema_migrations"""
                ).fetchall()
                by_id = {row[0]: row for row in rows}
                if any(row[0] not in MIGRATION_PLAN for row in rows):
                    raise SchemaCompatibilityError(
                        "The saved migration ledger is incomplete or inconsistent."
                    )
                for target, migration_id in enumerate(MIGRATION_PLAN[:8], start=1):
                    row = by_id.get(migration_id)
                    if (
                        row is None or int(row[1]) != target or row[2] != "completed"
                        or not row[5] or (target == 8 and row[5] != recorded)
                    ):
                        raise SchemaCompatibilityError(
                            "The saved migration ledger is incomplete or inconsistent."
                        )
                pending = by_id.get(EVIDENCE_RETIREMENT_MIGRATION_ID)
                if len(by_id) != 8 + (1 if pending else 0):
                    raise SchemaCompatibilityError(
                        "The saved migration ledger is incomplete or inconsistent."
                    )
                if pending is None:
                    if not recorded or live_fingerprint != recorded:
                        raise SchemaCompatibilityError(
                            "The saved schema fingerprint does not match the live database."
                        )
                else:
                    status_shape_valid = (
                        pending[2] == "started"
                        and pending[5] is None
                        and pending[6] is None
                        and pending[7] is None
                    ) or (
                        pending[2] == "failed"
                        and pending[5] == live_fingerprint
                        and pending[6] is None
                        and bool(str(pending[7] or "").strip())
                    )
                    if (
                        int(pending[1]) != 9
                        or pending[2] not in {"started", "failed"}
                        or int(pending[3]) < 1
                        or pending[4] != recorded
                        or not status_shape_valid
                        or not (
                            live_fingerprint == recorded
                            or _matches_exact_v9_retirement_schema(
                                connection, base_fingerprint=recorded,
                            )
                        )
                    ):
                        raise SchemaCompatibilityError(
                            "The version 9 retirement migration is not exactly resumable."
                        )
            elif 9 <= int(schema_version) < WRITABLE_SCHEMA_VERSION:
                _validate_additive_migration_source(connection, int(schema_version), int(contract_version), plan_digest)
            elif int(schema_version) == 5:
                if SCHEMA_CONTRACT_VERSION >= 7:
                    raise SchemaCompatibilityError(
                        "This image requires version 5 data to be upgraded by the exact "
                        "phase4 bridge image before starting version 7."
                    )
                if int(contract_version) != 5:
                    raise SchemaCompatibilityError(
                        "The saved version 5 schema contract is inconsistent."
                    )
                if plan_digest != migration_plan_digest(MIGRATION_PLAN[:5]):
                    raise SchemaCompatibilityError(
                        "The saved version 5 migration plan does not match this image."
                    )
                live_fingerprint = schema_fingerprint(connection)
                recorded = connection.execute(
                    "SELECT schema_fingerprint FROM nct_schema_state WHERE singleton = 1"
                ).fetchone()[0]
                pending_current = connection.execute(
                    """SELECT target_schema_version, status, attempts,
                              before_schema_fingerprint, after_schema_fingerprint,
                              completed_at, error_summary
                         FROM nct_schema_migrations WHERE migration_id = ?""",
                    (VLAN_EVIDENCE_MIGRATION_ID,),
                ).fetchone()
                prior_ids = MIGRATION_PLAN[:5]
                prior_rows = connection.execute(
                    """SELECT migration_id, target_schema_version, status,
                              after_schema_fingerprint
                         FROM nct_schema_migrations"""
                ).fetchall()
                allowed_ids = set(MIGRATION_PLAN)
                if any(row[0] not in allowed_ids for row in prior_rows):
                    raise SchemaCompatibilityError(
                        "The saved migration ledger is incomplete or inconsistent."
                    )
                prior_by_id = {row[0]: row for row in prior_rows}
                for target, migration_id in enumerate(prior_ids, start=1):
                    row = prior_by_id.get(migration_id)
                    if (
                        row is None
                        or row[1] != target
                        or row[2] != "completed"
                        or not row[3]
                        or (target == 5 and row[3] != recorded)
                    ):
                        raise SchemaCompatibilityError(
                            "The saved migration ledger is incomplete or inconsistent."
                        )
                if len(prior_by_id) != 5 + (1 if pending_current is not None else 0):
                    raise SchemaCompatibilityError(
                        "The saved migration ledger is incomplete or inconsistent."
                    )
                if pending_current is None:
                    if not recorded or live_fingerprint != recorded:
                        raise SchemaCompatibilityError(
                            "The saved schema fingerprint does not match the live database."
                        )
                else:
                    (
                        target, status, attempts, before_fingerprint,
                        after_fingerprint, completed_at, error_summary,
                    ) = pending_current
                    status_shape_valid = (
                        status == "started"
                        and after_fingerprint is None
                        and completed_at is None
                        and error_summary is None
                    ) or (
                        status == "failed"
                        and after_fingerprint == live_fingerprint
                        and completed_at is None
                        and bool(str(error_summary or "").strip())
                    )
                    if (
                        int(target) != 6
                        or status not in {"started", "failed"}
                        or not status_shape_valid
                        or int(attempts) < 1
                        or before_fingerprint != recorded
                    ):
                        raise SchemaCompatibilityError(
                            "The saved migration ledger is incomplete or inconsistent."
                        )
                    exact_before = live_fingerprint == recorded
                    exact_after = _matches_exact_v6_vlan_schema(
                        connection, base_fingerprint=recorded,
                    )
                    if not exact_before and not exact_after:
                        raise SchemaCompatibilityError(
                            "The saved schema fingerprint does not match an exact resumable migration."
                        )
            elif int(schema_version) == 6:
                if SCHEMA_CONTRACT_VERSION >= 8:
                    raise SchemaCompatibilityError("Use the exact Phase 5 R1 bridge to upgrade version 6 to sealed version 7 before starting version 8")
                if int(contract_version) != 6:
                    raise SchemaCompatibilityError(
                        "The saved version 6 schema contract is inconsistent."
                    )
                if plan_digest != migration_plan_digest(MIGRATION_PLAN[:6]):
                    raise SchemaCompatibilityError(
                        "The saved version 6 migration plan does not match this image."
                    )
                live_fingerprint = schema_fingerprint(connection)
                recorded = connection.execute(
                    "SELECT schema_fingerprint FROM nct_schema_state WHERE singleton = 1"
                ).fetchone()[0]
                pending_current = connection.execute(
                    """SELECT target_schema_version, status, attempts,
                              before_schema_fingerprint, after_schema_fingerprint,
                              completed_at, error_summary
                         FROM nct_schema_migrations WHERE migration_id = ?""",
                    (MIGRATION_ID,),
                ).fetchone()
                prior_rows = connection.execute(
                    """SELECT migration_id, target_schema_version, status,
                              after_schema_fingerprint
                         FROM nct_schema_migrations"""
                ).fetchall()
                allowed_ids = set(MIGRATION_PLAN)
                if any(row[0] not in allowed_ids for row in prior_rows):
                    raise SchemaCompatibilityError(
                        "The saved migration ledger is incomplete or inconsistent."
                    )
                prior_by_id = {row[0]: row for row in prior_rows}
                for target, migration_id in enumerate(MIGRATION_PLAN[:6], start=1):
                    row = prior_by_id.get(migration_id)
                    if (
                        row is None
                        or row[1] != target
                        or row[2] != "completed"
                        or not row[3]
                        or (target == 6 and row[3] != recorded)
                    ):
                        raise SchemaCompatibilityError(
                            "The saved migration ledger is incomplete or inconsistent."
                        )
                if len(prior_by_id) != 6 + (1 if pending_current is not None else 0):
                    raise SchemaCompatibilityError(
                        "The saved migration ledger is incomplete or inconsistent."
                    )
                if pending_current is None:
                    schema_origin = connection.execute(
                        """SELECT originating_build_id, originating_build_commit
                             FROM nct_schema_state WHERE singleton = 1"""
                    ).fetchone()
                    expected_fingerprint = SUPPORTED_V6_SCHEMA_FINGERPRINTS.get(
                        tuple(schema_origin)
                    )
                    if (
                        not expected_fingerprint
                        or recorded != expected_fingerprint
                        or live_fingerprint != expected_fingerprint
                    ):
                        raise SchemaCompatibilityError(
                            "The saved version 6 schema is not an exact supported Range source."
                        )
                else:
                    (
                        target, status, attempts, before_fingerprint,
                        after_fingerprint, completed_at, error_summary,
                    ) = pending_current
                    status_shape_valid = (
                        status == "started"
                        and after_fingerprint is None
                        and completed_at is None
                        and error_summary is None
                    ) or (
                        status == "failed"
                        and after_fingerprint == live_fingerprint
                        and completed_at is None
                        and bool(str(error_summary or "").strip())
                    )
                    if (
                        int(target) != 7
                        or status not in {"started", "failed"}
                        or not status_shape_valid
                        or int(attempts) < 1
                        or before_fingerprint != recorded
                    ):
                        raise SchemaCompatibilityError(
                            "The saved migration ledger is incomplete or inconsistent."
                        )
                    if live_fingerprint not in {
                        recorded,
                        EXPECTED_V7_UPGRADE_SCHEMA_FINGERPRINT,
                    }:
                        raise SchemaCompatibilityError(
                            "The saved schema fingerprint does not match an exact resumable migration."
                        )
            elif int(schema_version) in {1, 2, 3, 4}:
                raise SchemaCompatibilityError(
                    "This image requires older saved schemas to be upgraded to version 5 first."
                )
            current_version = int(schema_version)
        else:
            current_version = 0

        before = (
            connection.execute(
                "SELECT schema_fingerprint FROM nct_schema_state WHERE singleton=1"
            ).fetchone()[0]
            if current_version in {7, 8, 9}
            else schema_fingerprint(connection)
        )
        if current_version == 0:
            connection.execute(
                """INSERT INTO nct_schema_migrations(
                       migration_id, target_schema_version, originating_build_id,
                       originating_build_commit, status, attempts, first_started_at,
                       last_started_at, completed_at, before_schema_fingerprint,
                       after_schema_fingerprint, error_summary
                   ) VALUES (?, 1, ?, ?, 'completed', 1, ?, ?, ?, ?, ?, NULL)
                   ON CONFLICT(migration_id) DO UPDATE SET
                       target_schema_version = 1,
                       originating_build_id = excluded.originating_build_id,
                       originating_build_commit = excluded.originating_build_commit,
                       status = 'completed', attempts = MAX(attempts, 1),
                       last_started_at = excluded.last_started_at,
                       completed_at = excluded.completed_at,
                       before_schema_fingerprint = excluded.before_schema_fingerprint,
                       after_schema_fingerprint = excluded.after_schema_fingerprint,
                       error_summary = NULL""",
                (
                    LEGACY_MIGRATION_ID, BUILD_ID, BUILD_COMMIT,
                    now, now, now, before, before,
                ),
            )
        if current_version in {0, 1}:
            connection.execute(
                """INSERT INTO nct_schema_migrations(
                       migration_id, target_schema_version, originating_build_id,
                       originating_build_commit, status, attempts, first_started_at,
                       last_started_at, completed_at, before_schema_fingerprint,
                       after_schema_fingerprint, error_summary
                   ) VALUES (?, 2, ?, ?, 'completed', 1, ?, ?, ?, ?, ?, NULL)
                   ON CONFLICT(migration_id) DO UPDATE SET
                       target_schema_version = 2,
                       originating_build_id = excluded.originating_build_id,
                       originating_build_commit = excluded.originating_build_commit,
                       status = 'completed', attempts = MAX(attempts, 1),
                       last_started_at = excluded.last_started_at,
                       completed_at = excluded.completed_at,
                       before_schema_fingerprint = excluded.before_schema_fingerprint,
                       after_schema_fingerprint = excluded.after_schema_fingerprint,
                       error_summary = NULL""",
                (
                    WORK_COORDINATION_MIGRATION_ID, BUILD_ID, BUILD_COMMIT,
                    now, now, now, before, before,
                ),
            )
        if current_version in {0, 1, 2}:
            connection.execute(
                """INSERT INTO nct_schema_migrations(
                       migration_id, target_schema_version, originating_build_id,
                       originating_build_commit, status, attempts, first_started_at,
                       last_started_at, completed_at, before_schema_fingerprint,
                       after_schema_fingerprint, error_summary
                   ) VALUES (?, 3, ?, ?, 'completed', 1, ?, ?, ?, ?, ?, NULL)
                   ON CONFLICT(migration_id) DO UPDATE SET
                       target_schema_version = 3,
                       originating_build_id = excluded.originating_build_id,
                       originating_build_commit = excluded.originating_build_commit,
                       status = 'completed', attempts = MAX(attempts, 1),
                       last_started_at = excluded.last_started_at,
                       completed_at = excluded.completed_at,
                       before_schema_fingerprint = excluded.before_schema_fingerprint,
                       after_schema_fingerprint = excluded.after_schema_fingerprint,
                       error_summary = NULL""",
                (
                    SCHEDULED_WORK_MIGRATION_ID, BUILD_ID, BUILD_COMMIT,
                    now, now, now, before, before,
                ),
            )
        if current_version in {0, 1, 2, 3}:
            connection.execute(
                """INSERT INTO nct_schema_migrations(
                       migration_id, target_schema_version, originating_build_id,
                       originating_build_commit, status, attempts, first_started_at,
                       last_started_at, completed_at, before_schema_fingerprint,
                       after_schema_fingerprint, error_summary
                   ) VALUES (?, 4, ?, ?, 'completed', 1, ?, ?, ?, ?, ?, NULL)
                   ON CONFLICT(migration_id) DO UPDATE SET
                       target_schema_version = 4,
                       originating_build_id = excluded.originating_build_id,
                       originating_build_commit = excluded.originating_build_commit,
                       status = 'completed', attempts = MAX(attempts, 1),
                       last_started_at = excluded.last_started_at,
                       completed_at = excluded.completed_at,
                       before_schema_fingerprint = excluded.before_schema_fingerprint,
                       after_schema_fingerprint = excluded.after_schema_fingerprint,
                       error_summary = NULL""",
                (
                    DEVICE_CONTACT_MIGRATION_ID, BUILD_ID, BUILD_COMMIT,
                    now, now, now, before, before,
                ),
            )
        if current_version in {0, 1, 2, 3, 4}:
            connection.execute(
                """INSERT INTO nct_schema_migrations(
                       migration_id, target_schema_version, originating_build_id,
                       originating_build_commit, status, attempts, first_started_at,
                       last_started_at, completed_at, before_schema_fingerprint,
                       after_schema_fingerprint, error_summary
                   ) VALUES (?, 5, ?, ?, 'completed', 1, ?, ?, ?, ?, ?, NULL)
                   ON CONFLICT(migration_id) DO UPDATE SET
                       target_schema_version = 5,
                       originating_build_id = excluded.originating_build_id,
                       originating_build_commit = excluded.originating_build_commit,
                       status = 'completed', attempts = MAX(attempts, 1),
                       last_started_at = excluded.last_started_at,
                       completed_at = excluded.completed_at,
                       before_schema_fingerprint = excluded.before_schema_fingerprint,
                       after_schema_fingerprint = excluded.after_schema_fingerprint,
                       error_summary = NULL""",
                (
                    MISSION_ENVIRONMENT_MIGRATION_ID, BUILD_ID, BUILD_COMMIT,
                    now, now, now, before, before,
                ),
            )
        if current_version in {0, 1, 2, 3, 4}:
            connection.execute(
                """INSERT INTO nct_schema_migrations(
                       migration_id, target_schema_version, originating_build_id,
                       originating_build_commit, status, attempts, first_started_at,
                       last_started_at, completed_at, before_schema_fingerprint,
                       after_schema_fingerprint, error_summary
                   ) VALUES (?, 6, ?, ?, 'completed', 1, ?, ?, ?, ?, ?, NULL)
                   ON CONFLICT(migration_id) DO UPDATE SET
                       target_schema_version = 6,
                       originating_build_id = excluded.originating_build_id,
                       originating_build_commit = excluded.originating_build_commit,
                       status = 'completed', attempts = MAX(attempts, 1),
                       last_started_at = excluded.last_started_at,
                       completed_at = excluded.completed_at,
                       before_schema_fingerprint = excluded.before_schema_fingerprint,
                       after_schema_fingerprint = excluded.after_schema_fingerprint,
                       error_summary = NULL""",
                (
                    VLAN_EVIDENCE_MIGRATION_ID, BUILD_ID, BUILD_COMMIT,
                    now, now, now, before, before,
                ),
            )
        if current_version == 0 and WRITABLE_SCHEMA_VERSION >= 8:
            existing_intent = connection.execute("SELECT sql FROM sqlite_master WHERE name='nct_schema_migration_intents'").fetchone()
            if existing_intent is None:
                connection.execute(HISTORY_INTENT_DDL)
            elif _normalized_sql(existing_intent[0]) != _normalized_sql(HISTORY_INTENT_DDL):
                raise SchemaCompatibilityError("Bootstrap migration intent storage changed")
            connection.execute("""INSERT INTO nct_schema_migrations VALUES (?,7,?,?,'completed',1,?,?,?,?,?,NULL) ON CONFLICT(migration_id) DO NOTHING""", (ARKIME_RUNTIME_MIGRATION_ID, BUILD_ID, BUILD_COMMIT, now, now, now, before, before))
            if WRITABLE_SCHEMA_VERSION >= 9:
                connection.execute(
                    """INSERT INTO nct_schema_migrations VALUES (
                           ?,8,?,?,'completed',1,?,?,?,?,?,NULL
                       ) ON CONFLICT(migration_id) DO NOTHING""",
                    (
                        HISTORY_RULES_MIGRATION_ID, BUILD_ID, BUILD_COMMIT,
                        now, now, now, before, before,
                    ),
                )
            if WRITABLE_SCHEMA_VERSION >= 10:
                connection.execute("""INSERT INTO nct_schema_migrations VALUES (
                    ?,9,?,?,'completed',1,?,?,?,?,?,NULL) ON CONFLICT(migration_id) DO NOTHING""",
                    (EVIDENCE_RETIREMENT_MIGRATION_ID, BUILD_ID, BUILD_COMMIT, now, now, now, before, before))
        target_schema_version = (
            current_version + 1 if current_version in {5, *range(8, WRITABLE_SCHEMA_VERSION)}
            else WRITABLE_SCHEMA_VERSION
        )
        target_migration_id = MIGRATION_PLAN[target_schema_version - 1]
        previous = connection.execute(
            "SELECT attempts, first_started_at FROM nct_schema_migrations WHERE migration_id = ?",
            (target_migration_id,),
        ).fetchone()
        attempts = int(previous[0]) + 1 if previous else 1
        first_started_at = previous[1] if previous else now
        connection.execute(
            """INSERT INTO nct_schema_migrations(
                   migration_id, target_schema_version, originating_build_id,
                   originating_build_commit, status, attempts, first_started_at,
                   last_started_at, completed_at, before_schema_fingerprint,
                   after_schema_fingerprint, error_summary
               ) VALUES (?, ?, ?, ?, 'started', ?, ?, ?, NULL, ?, NULL, NULL)
               ON CONFLICT(migration_id) DO UPDATE SET
                   target_schema_version = excluded.target_schema_version,
                   originating_build_id = excluded.originating_build_id,
                   originating_build_commit = excluded.originating_build_commit,
                   status = 'started', attempts = excluded.attempts,
                   last_started_at = excluded.last_started_at, completed_at = NULL,
                   after_schema_fingerprint = NULL, error_summary = NULL""",
            (
                target_migration_id,
                target_schema_version,
                BUILD_ID,
                BUILD_COMMIT,
                attempts,
                first_started_at,
                now,
                before,
            ),
        )
        connection.execute(
            """INSERT INTO nct_schema_state(
                   singleton, schema_contract_version, schema_version,
                   data_layout_contract, migration_plan_digest, schema_fingerprint,
                   originating_build_id, originating_build_commit, updated_at
               ) VALUES (1, ?, ?, ?, ?, NULL, ?, ?, ?)
               ON CONFLICT(singleton) DO UPDATE SET
                   schema_contract_version = excluded.schema_contract_version,
                   data_layout_contract = excluded.data_layout_contract,
                   migration_plan_digest = excluded.migration_plan_digest,
                   originating_build_id = excluded.originating_build_id,
                   originating_build_commit = excluded.originating_build_commit,
                   updated_at = excluded.updated_at""",
            (
                current_version if 5 <= current_version < WRITABLE_SCHEMA_VERSION else SCHEMA_CONTRACT_VERSION,
                current_version,
                DATA_LAYOUT_CONTRACT,
                (
                    migration_plan_digest(MIGRATION_PLAN[:current_version])
                    if 5 <= current_version < WRITABLE_SCHEMA_VERSION else migration_plan_digest()
                ),
                BUILD_ID,
                BUILD_COMMIT,
                now,
            ),
        )
        connection.commit()
    return MigrationAttempt(target_migration_id, target_schema_version, attempts)


def complete_schema_migration(db_path: Path, attempt: MigrationAttempt | None) -> None:
    if attempt is None:
        return
    if 7 <= attempt.target_schema_version <= WRITABLE_SCHEMA_VERSION:
        from app.arkime_connector import init_arkime_connector_storage
        from app.arkime_evidence import init_arkime_evidence_storage
        from app.arkime_history import init_arkime_history_storage
        from app.arkime_summary import init_arkime_summary_storage

        init_arkime_evidence_storage(db_path)
        init_arkime_summary_storage(db_path)
        init_arkime_connector_storage(db_path)
        init_arkime_history_storage(db_path)
    if 9 <= attempt.target_schema_version <= WRITABLE_SCHEMA_VERSION:
        from app.evidence_retirement import init_evidence_retirement_storage

        init_evidence_retirement_storage(db_path)
    now = _utc_now()
    with connect_database(db_path) as connection:
        connection.execute('BEGIN IMMEDIATE')
        after = schema_fingerprint(connection)
        active = connection.execute(
            """SELECT before_schema_fingerprint FROM nct_schema_migrations
               WHERE migration_id = ? AND status = 'started' AND attempts = ?""",
            (attempt.migration_id, attempt.attempt),
        ).fetchone()
        state = connection.execute(
            "SELECT schema_version FROM nct_schema_state WHERE singleton = 1"
        ).fetchone()
        if active is None or state is None:
            raise SchemaCompatibilityError("The active schema migration ledger changed.")
        current_version = int(state[0])
        base_fingerprint = active[0]
        if attempt.target_schema_version == 6:
            if current_version != 5 or not _matches_exact_v6_vlan_schema(
                connection, base_fingerprint=base_fingerprint,
            ):
                raise SchemaCompatibilityError(
                    "The exact version 6 VLAN schema was not applied cleanly."
                )
        elif attempt.target_schema_version == 7:
            sealed_base = base_fingerprint if current_version == 6 else None
            if current_version not in {0, 6} or not _matches_exact_v7_runtime_schema(
                connection, base_fingerprint=sealed_base,
            ):
                raise SchemaCompatibilityError(
                    "The exact version 7 Arkime/runtime schema was not applied cleanly."
                )
            if (
                current_version == 6
                and after != EXPECTED_V7_UPGRADE_SCHEMA_FINGERPRINT
            ):
                raise SchemaCompatibilityError(
                    "The version 7 upgrade schema fingerprint is not the reviewed result."
                )
        elif attempt.target_schema_version == 8:
            if current_version == 7:
                recorded = connection.execute("SELECT schema_fingerprint FROM nct_schema_state WHERE singleton=1").fetchone()[0]
                _validate_history_intent(connection, recorded)
                if _history_pair(connection) != _history_target():
                    raise SchemaCompatibilityError("The exact version 8 history rules were not applied")
            elif current_version != 0 or not _matches_exact_v7_runtime_schema(connection, base_fingerprint=None):
                raise SchemaCompatibilityError("Version 8 bootstrap runtime schema is incomplete")
            if _history_pair(connection) != _history_target():
                raise SchemaCompatibilityError("Version 8 bootstrap history rules are inconsistent")
        elif attempt.target_schema_version == 9:
            if current_version == 8:
                if not _matches_exact_v9_retirement_schema(
                    connection, base_fingerprint=base_fingerprint,
                ):
                    raise SchemaCompatibilityError(
                        "The exact version 9 retirement schema was not applied cleanly."
                    )
            elif current_version == 0:
                if not _matches_exact_v7_runtime_schema(
                    connection, base_fingerprint=None,
                ):
                    raise SchemaCompatibilityError(
                        "Version 9 bootstrap runtime schema is incomplete."
                    )
                if _history_pair(connection) != _history_target():
                    raise SchemaCompatibilityError(
                        "Version 9 bootstrap history rules are inconsistent."
                    )
                if not _matches_exact_v9_retirement_schema(
                    connection, base_fingerprint=None,
                ):
                    raise SchemaCompatibilityError(
                        "Version 9 bootstrap retirement schema is incomplete."
                    )
            else:
                raise SchemaCompatibilityError(
                    "Version 9 requires an exact version 8 source or fresh database."
                )
        elif 10 <= attempt.target_schema_version <= 19:
            if current_version == 0:
                if not (
                    _matches_exact_v7_runtime_schema(connection, base_fingerprint=None)
                    and _history_pair(connection) == _history_target()
                    and _matches_exact_v9_retirement_schema(connection, base_fingerprint=None)
                ):
                    raise SchemaCompatibilityError('This bootstrap requires the complete foundation schema.')
            elif current_version != attempt.target_schema_version - 1 or after != base_fingerprint:
                raise SchemaCompatibilityError('The sealed source schema changed before migration.')
            if current_version < 10:
                from app.scoped_hostnames import create_scoped_hostname_schema

                create_scoped_hostname_schema(connection)
                after = schema_fingerprint(connection)
            if current_version < 11 <= attempt.target_schema_version:
                from app.map_capture_evidence import create_map_capture_schema

                if current_version == 0:
                    connection.execute(
                        """INSERT INTO nct_schema_migrations VALUES (
                               ?,10,?,?,'completed',1,?,?,?,?,?,NULL
                           )""",
                        (SCOPED_HOSTNAMES_MIGRATION_ID, BUILD_ID, BUILD_COMMIT, now, now, now,
                         base_fingerprint, after),
                    )
                create_map_capture_schema(connection)
                after = schema_fingerprint(connection)
                if attempt.target_schema_version >= 12:
                    connection.execute(
                        """INSERT INTO nct_schema_migrations VALUES (
                               ?,11,?,?,'completed',1,?,?,?,?,?,NULL
                           )""",
                        (MAP_CAPTURE_MIGRATION_ID, BUILD_ID, BUILD_COMMIT, now, now, now,
                         base_fingerprint, after),
                    )
            if current_version < 13 <= attempt.target_schema_version:
                from app.hostname_network_evidence import create_hostname_network_schema

                if current_version == 0:
                    connection.execute(
                        """INSERT INTO nct_schema_migrations VALUES (
                               ?,12,?,?,'completed',1,?,?,?,?,?,NULL
                           )""",
                        (MANUAL_HOSTNAMES_MIGRATION_ID, BUILD_ID, BUILD_COMMIT, now, now, now,
                         after, after),
                    )
                create_hostname_network_schema(connection)
                after = schema_fingerprint(connection)
                if attempt.target_schema_version > 13:
                    connection.execute(
                        """INSERT INTO nct_schema_migrations VALUES (
                               ?,13,?,?,'completed',1,?,?,?,?,?,NULL
                           )""",
                        (HOSTNAME_NETWORK_MIGRATION_ID, BUILD_ID, BUILD_COMMIT, now, now, now,
                         base_fingerprint, after),
                    )
            if current_version < 14 <= attempt.target_schema_version:
                from app.vyos_lease_evidence import create_vyos_lease_schema

                before_vyos = after
                create_vyos_lease_schema(connection)
                after = schema_fingerprint(connection)
                if attempt.target_schema_version > 14:
                    connection.execute(
                        """INSERT INTO nct_schema_migrations VALUES (
                               ?,14,?,?,'completed',1,?,?,?,?,?,NULL
                           )""",
                        (VYOS_LEASE_MIGRATION_ID, BUILD_ID, BUILD_COMMIT, now, now, now, before_vyos, after),
                    )
            if current_version < 15 <= attempt.target_schema_version:
                from app.short_hostname_review import create_short_hostname_review_schema

                before_short_dns = after
                create_short_hostname_review_schema(connection, db_path)
                after = schema_fingerprint(connection)
                if attempt.target_schema_version > 15:
                    connection.execute(
                        """INSERT INTO nct_schema_migrations VALUES (
                               ?,15,?,?,'completed',1,?,?,?,?,?,NULL
                           )""",
                        (SHORT_DNS_MIGRATION_ID, BUILD_ID, BUILD_COMMIT, now, now, now, before_short_dns, after),
                    )
            if current_version < 16 <= attempt.target_schema_version:
                from app.vyos_lease_evidence import add_vyos_arp_schema

                before_arp = after
                add_vyos_arp_schema(connection)
                after = schema_fingerprint(connection)
                if attempt.target_schema_version > 16:
                    connection.execute(
                        """INSERT INTO nct_schema_migrations VALUES (
                               ?,16,?,?,'completed',1,?,?,?,?,?,NULL
                           )""",
                        (VYOS_ARP_MIGRATION_ID, BUILD_ID, BUILD_COMMIT, now, now, now, before_arp, after),
                    )
            if current_version < 17 <= attempt.target_schema_version:
                from app.individual_access import initialize

                before_access = after
                initialize(connection)
                after = schema_fingerprint(connection)
                if attempt.target_schema_version > 17:
                    connection.execute(
                        """INSERT INTO nct_schema_migrations VALUES (
                               ?,17,?,?,'completed',1,?,?,?,?,?,NULL
                           )""",
                        (INDIVIDUAL_ACCESS_MIGRATION_ID, BUILD_ID, BUILD_COMMIT, now, now, now, before_access, after),
                    )
            if current_version < 18 <= attempt.target_schema_version:
                from app.custom_roles import initialize_roles

                before_roles = after
                initialize_roles(connection)
                after = schema_fingerprint(connection)
                if attempt.target_schema_version > 18:
                    connection.execute(
                        """INSERT INTO nct_schema_migrations VALUES (
                               ?,18,?,?,'completed',1,?,?,?,?,?,NULL
                           )""",
                        (CUSTOM_ROLES_MIGRATION_ID, BUILD_ID, BUILD_COMMIT, now, now, now, before_roles, after),
                    )
            if attempt.target_schema_version == 19:
                from app.individual_access import initialize_network_limits

                initialize_network_limits(connection)
                after = schema_fingerprint(connection)
        else:
            raise SchemaCompatibilityError("The active migration target is unsupported.")
        updated = connection.execute(
            """UPDATE nct_schema_migrations
                  SET status = 'completed', completed_at = ?,
                      after_schema_fingerprint = ?, error_summary = NULL
                WHERE migration_id = ? AND status = 'started' AND attempts = ?""",
            (now, after, attempt.migration_id, attempt.attempt),
        ).rowcount
        if updated != 1:
            raise SchemaCompatibilityError("The active schema migration ledger changed.")
        connection.execute(
            """UPDATE nct_schema_state
                  SET schema_contract_version = ?, schema_version = ?,
                      data_layout_contract = ?, migration_plan_digest = ?,
                      schema_fingerprint = ?, originating_build_id = ?,
                      originating_build_commit = ?, updated_at = ?
                WHERE singleton = 1""",
            (
                attempt.target_schema_version,
                attempt.target_schema_version,
                DATA_LAYOUT_CONTRACT,
                migration_plan_digest(MIGRATION_PLAN[:attempt.target_schema_version]),
                after,
                BUILD_ID,
                BUILD_COMMIT,
                now,
            ),
        )
        connection.commit()


def fail_schema_migration(
    db_path: Path, attempt: MigrationAttempt | None, error: BaseException
) -> None:
    if attempt is None or not db_path.exists():
        return
    summary = f"{type(error).__name__}: {error}"[:500]
    try:
        with connect_database(db_path) as connection:
            interrupted_fingerprint = schema_fingerprint(connection)
            connection.execute(
                """UPDATE nct_schema_migrations
                      SET status = 'failed', after_schema_fingerprint = ?,
                          error_summary = ?
                    WHERE migration_id = ? AND status = 'started' AND attempts = ?""",
                (
                    interrupted_fingerprint,
                    summary,
                    attempt.migration_id,
                    attempt.attempt,
                ),
            )
            connection.commit()
    except sqlite3.Error:
        # Preserve the original startup error. A still-started row is intentionally
        # treated as interrupted and is safe to resume through the same idempotent plan.
        pass


def schema_state(db_path: Path) -> dict[str, object]:
    with connect_database(db_path, read_only=True) as connection:
        row = connection.execute(
            """SELECT schema_contract_version, schema_version, data_layout_contract,
                      migration_plan_digest, schema_fingerprint,
                      originating_build_id, originating_build_commit, updated_at
                 FROM nct_schema_state WHERE singleton = 1"""
        ).fetchone()
        if row is None:
            raise SchemaCompatibilityError("The data has no NCT schema contract.")
        ledger = connection.execute(
            """SELECT migration_id, target_schema_version, originating_build_id,
                      originating_build_commit, status, attempts, first_started_at,
                      last_started_at, completed_at, before_schema_fingerprint,
                      after_schema_fingerprint, error_summary
                 FROM nct_schema_migrations
                ORDER BY CASE migration_id
                    WHEN 'nct-foundation-data-contract-v1' THEN 1
                    WHEN 'nct-work-coordination-v2' THEN 2
                    WHEN 'nct-scheduled-occurrences-v3' THEN 3
                    WHEN 'nct-device-contact-fencing-v4' THEN 4
                    WHEN 'nct-mission-environment-v5' THEN 5
                    WHEN 'nct-scoped-vlan-evidence-v6' THEN 6
                    WHEN 'nct-arkime-and-runtime-schema-v7' THEN 7
                    WHEN 'nct-scan-history-rules-v8' THEN 8
                    ELSE 99 END,
                    first_started_at, migration_id"""
        ).fetchall()
        live_fingerprint = schema_fingerprint(connection)
    keys = (
        "migration_id", "target_schema_version", "originating_build_id",
        "originating_build_commit", "status", "attempts", "first_started_at",
        "last_started_at", "completed_at", "before_schema_fingerprint",
        "after_schema_fingerprint", "error_summary",
    )
    return {
        "schema_contract_version": int(row[0]),
        "schema_version": int(row[1]),
        "data_layout_contract": row[2],
        "migration_plan_digest": row[3],
        "recorded_schema_fingerprint": row[4],
        "live_schema_fingerprint": live_fingerprint,
        "schema_fingerprint_matches": row[4] == live_fingerprint,
        "originating_build_id": row[5],
        "originating_build_commit": row[6],
        "updated_at": row[7],
        "migration_ledger": [dict(zip(keys, values)) for values in ledger],
    }
