from __future__ import annotations

from enum import Enum

from app.evidence_time import scan_time
from app.database import configure_database, connect_database
from app.scan_limits import Decision as ScanLimitDecision, decisions as scan_limit_decisions
from app.scan_limit_preview import (
    ChangedReview, SaveLimitReview, ScanLimitProposal, latest_limit_review,
    preview_limits, save_limit_review,
)
from app.artifacts import (
    get_artifact,
    init_artifact_storage,
    register_artifact_bytes,
)
from app.arkime_evidence import (
    ArkimeEvidenceConflict,
    ArkimeEvidenceError,
    MAX_ARKIME_JSON_BYTES,
    get_arkime_import,
    import_arkime_sessions_json,
    init_arkime_evidence_storage,
    list_arkime_imports,
    read_verified_arkime_source,
)
from app.arkime_summary import (
    ArkimeSummaryConflict,
    ArkimeSummaryError,
    MAX_ARKIME_SUMMARY_BYTES,
    get_arkime_summary_import,
    import_arkime_summary_csv,
    init_arkime_summary_storage,
    list_arkime_summary_imports,
    read_verified_arkime_summary_source,
)
from app.arkime_coverage import (
    ArkimeCoverageConflict,
    ArkimeCoverageError,
    list_arkime_coverage_windows,
)
from app.arkime_analytics import (
    ArkimeAnalyticsError,
    analyze_arkime_import,
    build_hunt_arkime_context,
    parse_arkime_filter_expression,
)
from app.arkime_ui import arkime_page
from app.arkime_service_comparison import ArkimeComparisonChanged, compare_unobserved_services
from app.arkime_connector import (
    ArkimeConnectorConflict,
    ArkimeConnectorError,
    cancel_pull_run,
    connector_status,
    create_pull_profile,
    enqueue_pull_now,
    init_arkime_connector_storage,
    list_pull_profiles,
    list_pull_runs,
    recover_interrupted_pulls,
    retry_pull_run,
    set_pull_profile_enabled,
    start_arkime_pull_worker,
    stop_arkime_pull_worker,
)
from app.arkime_history import (
    ArkimeHistoryConflict,
    ArkimeHistoryError,
    build_arkime_history,
    get_arkime_history,
    get_arkime_history_path_evidence,
    get_arkime_history_record_exclusions,
    init_arkime_history_storage,
    list_arkime_histories,
    list_arkime_history_streams,
)
from app.nmap_evidence import nmap_xml_coverage
from app.pipeline_intake import (
    NMAP_INGESTION_POLICY_VERSION,
    init_pipeline_intake_storage,
    recover_missing_automated_nmap_intents,
)
from app.assigned_nmap_ingestion import AssignedNmapConflict
from app.automated_nmap_foundation import (
    AutomatedNmapFoundationConflict,
    get_automated_scan_foundation_status,
    init_automated_nmap_foundation_storage,
)
from app.automated_nmap_scope_corrections import (
    AutomatedNmapScopeCorrectionConflict,
    correct_automated_nmap_scope_handoff,
    init_automated_nmap_scope_correction_storage,
)
from app.evidence_scope_assignments import (
    EvidenceScopeConflict,
    assign_artifact_scope,
    correct_artifact_scope,
    init_evidence_scope_assignment_storage,
)
from app.foundation_evidence import (
    FoundationEvidenceConflict,
    compare_foundation_receipt_services,
    get_foundation_current_service_states,
    get_foundation_endpoint_evidence,
    get_foundation_latest_observations,
    get_foundation_last_open_service_observations,
    get_foundation_mac_associations,
    get_foundation_receipt_services,
    get_foundation_scope_evidence,
    list_foundation_evidence_scopes,
)
from app.nmap_assignment_workflow import (
    active_assignment_scope_options,
    get_manual_nmap_assignment_status,
    list_manual_nmap_assignment_statuses,
    manual_nmap_assignment_for_processing,
)
from app.storage_health import (
    analyze_storage,
    init_storage_health_storage,
    recover_incomplete_compactions,
    resume_storage_jobs,
    start_storage_job,
    stop_storage_jobs,
    storage_status,
)
from app.evidence_maintenance import (
    EvidenceMaintenanceBlocked,
    evidence_mutation,
    guarded_evidence_mutation,
    recovery_required as evidence_recovery_required,
)
from app.storage_ui import storage_page
from app.retention_preview import PreviewChanged, preview_arkime_retention
from app.exploit_references_ui import exploit_references_page
from app.runtime_health import runtime_health_snapshot
from app.shared_storage_contract import shared_storage_status
from app.runtime_trends import (
    runtime_trends_snapshot,
    start_runtime_trends,
    stop_runtime_trends,
)
from app.writer_guard import acquire_application_writer_guard
from app.work_coordination import (
    clear_work_recovery,
    init_work_coordination_storage,
    work_lease_status,
)
from app.scan_work_recovery import (
    ScanWorkRecoveryError,
    clear_passive_recovery_pause,
    clear_recovery_gate,
    clear_recovery_pause,
    collection_pause_summary,
    device_contact_paused,
    diagnose_scan_work,
    local_processing_paused,
    passive_contact_paused,
    pause_for_diagnosis,
    recovery_pause,
    scan_contact_paused,
    storage_maintenance_paused,
    validate_recovery_gate,
    write_recovery_pause,
)
from app.device_contact_work import init_device_contact_work_storage
from app.schema_compatibility import (
    WRITABLE_SCHEMA_VERSION,
    begin_schema_migration,
    complete_schema_migration,
    fail_schema_migration,
)
from app.evidence_retirement import (
    EvidenceAlreadyRetired,
    EvidenceRetirementBlocked,
    EvidenceRetirementError,
    RetiredEvidenceDependency,
    init_evidence_retirement_storage,
    list_retirement_records,
    preview_evidence_retirement,
    require_active_encounter,
    retirement_authority_token,
    require_active_registered_content,
    retire_evidence,
    retirement_cache_token_for_sources,
)
from app.evidence_retirement_sources import (
    ARKIME_SESSIONS_IMPORT,
    ARKIME_SUMMARY_IMPORT,
    DEVICE_COLLECTION,
    HOSTNAME_EVIDENCE_UPLOAD,
    NMAP_IMPORT,
    NMAP_SCAN_RUN,
    adapter_for_source,
)
from app.retirement_runtime import (
    RetirementRuntimeError,
    require_retirement_controls_ready,
    require_retirement_startup_ready,
    retirement_commit_window,
    retirement_controls_available,
    retirement_runtime_status,
    runtime_config as retirement_runtime_config,
    validate_retirement_projection_runtime,
    validate_retirement_runtime,
)
from app.retirement_review import issue_review_token, verify_review_token
from app.active_collection import (
    active_collection_enabled,
    active_collection_status,
    deployment_profile_status,
)
from app.lifecycle_health import (
    begin_shutdown,
    begin_startup,
    mark_failed,
    mark_ready,
    mark_stopped,
    probe_result,
)
from app.ingestion_status import list_ingestion_status
from app.derived_result_status import list_derived_result_status
from app.derived_version_inventory import (
    list_version_group_results,
    list_version_groups,
)
from app.derived_dependencies import (
    DerivedDependencyIntegrityError,
    UnsupportedDerivedDependency,
    list_input_dependents,
    list_input_observations,
    list_result_inputs,
)
from app.how_nct_works_ui import how_nct_works_page
from app.map_connection_traffic_ui import connection_traffic_page
from app.mission_environment_ui import mission_environment_page
from app.mission_environment import (
    SPECIAL_ROLE_KEYS,
    MissionEnvironmentConflict,
    ReviewedMissionScope,
    create_special_device_roles,
    get_mission_environment,
    init_mission_environment_storage,
    list_mission_history,
    network_ownership_history,
    record_network_ownership,
    retire_special_device_role,
    resolve_collection_mission_review,
    save_special_device_role,
    update_mission_tool,
    update_scope_context,
)
from app.runtime_tool_inventory import apply_bundled_tool_inventory
from app.collection_safety_setup import (
    bind_collection_scope_context_on_connection,
    CollectionSafetySetupIncomplete,
    get_collection_safety_status,
    record_collection_safety_review,
)
from app.network_scopes import (
    NetworkScopeConflict,
    archive_network_scope,
    create_network_scope,
    get_network_scope,
    list_network_scope_history,
    list_network_scopes,
    update_network_scope,
)
from app.poc import (
    active_scan_worker_ids,
    emergency_stop_and_clear_scan_queue,
    LEGACY_PROFILE_IDS,
    ScanOptions,
    ReviewedScopeAssociation,
    get_global_no_strike,
    get_import_history_item,
    get_scan_profile,
    get_scan_run_plan,
    init_poc_storage,
    list_scan_run_plans,
    dispatch_next_queued_run,
    normalize_ipv4_networks,
    recover_scheduler_state,
    recover_cancelled_status_files,
    cancellation_review_required,
    resume_scan_workers,
    router as poc_router,
    run_directory,
    schedule_worker,
    stop_scan_workers,
    stop_schedule_batch_workers,
    with_host_count,
    with_queue_state,
)
from app.saved_network_scope_associations import (
    SavedNetworkScopeConflict,
    attach_scope_associations,
    resolve_reviewed_scope_context,
)
from app.device_configs import (
    CONFIG_DIR,
    recover_interrupted_device_collections,
    router as device_config_router,
)
from app.device_evidence_catalog import (
    DeviceEvidenceCatalogError,
    reconcile_device_evidence_catalog,
)
from app.device_analysis_cache import (
    DeviceAnalysisSnapshotError,
    capture_device_analysis_snapshot,
)
from app.device_collection_profiles import init_device_collection_profile_storage
from app.device_analysis import (
    analyze_device_collection,
    init_device_analysis_storage,
    router as device_analysis_router,
)
from app.device_collection_authority import (
    DeviceCollectionDeleted,
    DeviceCollectionIncomplete,
    DeviceCollectionIntegrityError,
    init_device_collection_authority_storage,
)
from app.device_observations import (
    DeviceObservationConflict,
    assign_device_scope,
    correct_device_scope,
    get_device_interface_receipts,
    get_device_observation_status,
    init_device_observation_storage,
)
from app.device_vlan_observations import (
    get_device_vlan_observation_status,
    get_device_vlan_receipts,
    init_device_vlan_observation_storage,
)
from app.device_vlan_projection import (
    DeviceVlanProjectionChanged,
    DeviceVlanProjectionTooLarge,
    MAX_VLAN_EXPORT_BYTES,
    VLAN_EXPORT_COLUMNS,
    build_device_vlan_export_projection,
    build_device_vlan_projection,
    device_vlan_export_rows,
)
from app.derived_results import init_derived_result_storage
from app.derived_jobs import (
    DerivedJobConflict,
    enqueue_automated_nmap_scope_job,
    enqueue_manual_nmap_scope_job,
    enqueue_nmap_base_job,
    init_derived_job_storage,
    list_derived_jobs,
    recover_outdated_device_summary_jobs,
    recover_interrupted_derived_jobs,
    retry_derived_job,
    resume_derived_job_worker,
    start_derived_job_worker,
    stop_derived_job_worker,
)
from app.nmap_base_analysis import (
    analyze_scan_run_nmap_base,
    retire_legacy_scan_analysis_cache,
)
from app.retained_scan_analysis import (
    RetainedScanAnalysisUnavailable,
    load_prepared_scan_group,
    list_prepared_scan_group_metadata,
    latest_prepared_host_scan,
    list_prepared_scan_groups,
)
from app.device_analysis_ui import device_analysis_page
from app.device_ui import device_config_page
from app.hunting import (
    build_hunting_analysis,
    compare_hunting_results,
    correlate_hunting_identity,
    merge_hunting_analyses,
)
from app.hunting_ui import hunting_page
from app.hunt_inventory import (
    HuntFilters,
    HuntProjectionError,
    HuntProjectionLimitExceeded,
    StaleHuntRevisionError,
    compatible_hunt_json,
    hunt_findings_csv,
    hunt_overview,
    page_hunt_inventory,
)
from app.mac_enrichment import reset_oui_database_cache
from app.network_evidence_cache import (
    NetworkEvidenceCache,
    NetworkEvidenceCacheLimitExceeded,
    NetworkEvidenceSnapshot,
    NetworkEvidenceSourceChanged,
    capture_network_evidence_snapshot,
)
from app.passive_inventory import passive_inventory
from app import inventory_review
from app.network_inventory import (
    NETWORK_INVENTORY_SORTS,
    NetworkEvidenceUnavailableError,
    StaleNetworkEvidenceError,
    filtered_network_inventory_endpoints,
    filtered_network_inventory_ips,
    network_inventory_outliers,
    page_network_inventory,
)
from app.reachability import (
    build_vendor_policy_rule,
    build_source_exposure_report,
    classify_searchsploit_exposure,
    evaluate_reachability,
    evaluate_reachability_range,
    policy_rule_context,
    simulate_proposed_change_scenario,
    simulate_proposed_policy_control,
    simulate_proposed_route_control,
)
from app.reachability_ui import reachability_page
from app.saved_networks import list_saved_networks
from app.exposure_reports import (
    matches_network,
    report_dependencies,
    require_current_target,
    require_supported_names,
    topology_sources,
    exposure_port_snapshot,
    exposure_report_status,
    get_exposure_report,
    init_exposure_report_storage,
    list_exposure_report_summaries,
    save_exposure_report,
)
from app.network_semantics import (
    apply_external_gateway_role,
    clear_external_wan_gateway,
    get_air_gapped_designation,
    get_external_wan_gateway,
    get_external_wan_gateways,
    init_network_semantics_storage,
    set_air_gapped_designation,
    set_external_wan_gateway,
)
from app.host_identities import (
    annotate_scan_scope,
    apply_analysis_host_identities,
    scoped_address,
    import_host_identities,
    init_host_identity_storage,
    list_host_identities,
    retained_nmap_import_scopes,
    retained_nmap_run_scopes,
    HostnameSelectionConflict,
    select_host_identities,
    select_host_identity,
)
from app.hostname_evidence import build_hostname_workspace, hostname_input_state
from app.hostname_imports import (
    HOSTNAME_EVIDENCE_DIR,
    MAX_ARKIME_DNS_BYTES,
    hostname_accountability_file,
    hostname_evidence_file,
    list_hostname_evidence,
    store_hostname_evidence,
)
from app.hostname_ui import hostname_page
from app.ip_sort import ip_sort_key
from app.os_inference import infer_os_identity
from app.searchsploit import (
    MAX_ARCHIVE_BYTES,
    enrich_hunting_with_searchsploit,
    init_searchsploit_storage,
    install_searchsploit_archive,
    rollback_searchsploit_database,
    searchsploit_status,
    update_searchsploit_from_internet,
)
from app.searchsploit_results import load_retained_searchsploit_candidates
from app.identity import enrich_analysis_macs
from app.identity_overrides import (
    apply_analysis_os_overrides,
    delete_os_override,
    OsDecisionConflict,
    inference_review_history,
    init_os_override_storage,
    list_os_overrides,
    os_override_history,
    set_inference_review,
    set_os_override,
)
from app.exports import HOST_SUMMARY_FIELDS, PORT_LEVEL_FIELDS, host_summary_rows, port_level_rows, rows_to_csv
from app.nmap_presence import nmap_host_presence
from app.scan_profiles import (
    build_nmap_flags,
    build_phase_nmap_flags,
    requires_split_protocol_phases,
    scan_coverage,
    scan_display_name,
)
from app.comparison import (
    MAX_COMPARISON_HOST_DETAILS,
    MAX_COMPARISON_PORT_DETAILS,
    ComparisonLimitExceeded,
    compare_analyses,
    coverage_warnings,
    describe_run_group,
    group_is_comparable,
    group_run_manifests,
    merge_analyses,
    merge_scan_group,
    representative_coverage,
    run_group_key,
    select_same_scope_baseline,
)
from app.analysis_ui import analysis_page
from app.ui import operator_page
from app.viewing_scope_ui import viewing_page
from app.session_ui import analyst_admin_page, session_script
from app.scan_references_ui import scan_references_script
from app.view_preferences_ui import view_preferences_script
from app.request_identity import bind_signed_in_actor, signed_in_username
from app.build_info import APP_VERSION, BUILD_COMMIT, BUILD_ID
from app.auth import (
    SESSION_COOKIE,
    auth_enabled,
    auth_audit_history,
    cookie_secure,
    create_session,
    create_user,
    end_session,
    init_auth_storage,
    list_users,
    reset_user_password,
    session_hours,
    session_identity,
    set_user_disabled,
    verify_credentials,
)
from app.achievements import init_achievement_storage, list_achievements, unlock_achievement
from app.map_presets import MapPreferences
from app.workspaces import (
    WorkspaceConflict,
    delete_layout,
    init_workspace_storage,
    list_layouts,
    publish_layout,
    save_layout,
    set_default_layout,
)
from app.scan_collaboration import (
    DraftConflict,
    delete_scan_draft,
    get_scan_draft,
    init_scan_collaboration_storage,
    save_scan_draft,
)
from app.investigation_notes import (
    NoteConflict,
    delete_note,
    export_note_markdown,
    init_note_storage,
    list_notes,
    preview_note_branch,
    save_note,
    share_note,
)
from app.view_preferences import (
    map_preferences,
    save_map_preferences,
    ViewPreferenceConflict,
    delete_filter_preset,
    get_view_workspace,
    init_view_preference_storage,
    save_filter_preset,
    save_view_preference,
)
from app.shell_preferences import (
    delete_shared_theme,
    get_shell_preference,
    init_shell_preference_storage,
    list_shared_themes,
    publish_shared_theme,
    save_shell_preference,
)
import copy
import csv
import hashlib
import io
import ipaddress
import json
import math
import os
import re
import sqlite3
import threading
import uuid
import zipfile
from collections import Counter, defaultdict
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated, Literal
from defusedxml import ElementTree as ET

from fastapi import FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError, field_validator


DATA_DIR = Path(os.environ.get("ANALYZER_DATA_DIR", "/data"))
IMPORT_DIR = DATA_DIR / "imports"
PACKAGE_DIR = DATA_DIR / "packages"
DB_PATH = DATA_DIR / "analyzer.db"
MAX_EXPANDED_ADDRESSES = 65536
MAX_HOSTNAME_EVIDENCE_BYTES = 50 * 1024 * 1024
class TerrainSegment(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    targets: list[str] = Field(min_length=1)

    @field_validator("name")
    @classmethod
    def clean_name(cls, value: str) -> str:
        return value.strip()


class ReachabilityQuery(BaseModel):
    source: str = Field(min_length=1, max_length=64)
    destination: str = Field(min_length=1, max_length=64)
    protocol: Literal["tcp", "udp"] = "tcp"
    port: int = Field(ge=1, le=65535)
    flow_state: Literal["new", "established"] = "new"
    source_external: bool = False


class ReachabilitySimulationQuery(ReachabilityQuery):
    action: Literal["permit", "deny"]
    device_key: str = Field(min_length=1, max_length=160)
    interface_name: str | None = Field(default=None, max_length=160)
    insertion_index: int = Field(default=0, ge=0, le=100_000)
    vendor_rule: str | None = Field(default=None, max_length=20_000)
    template_id: str = Field(default="exact-service", min_length=1, max_length=80)
    traffic_target: Literal["forwarded", "router_local"] = "forwarded"


class ReachabilityPolicyTemplateQuery(ReachabilityQuery):
    action: Literal["permit", "deny"]
    device_key: str = Field(min_length=1, max_length=160)
    interface_name: str = Field(min_length=1, max_length=160)
    insertion_index: int = Field(default=0, ge=0, le=100_000)
    template_id: str = Field(default="exact-service", min_length=1, max_length=80)
    traffic_target: Literal["forwarded", "router_local"] = "forwarded"


class ReachabilityRouteSimulationQuery(ReachabilityQuery):
    action: Literal["add", "remove", "set_priority"]
    device_key: str = Field(min_length=1, max_length=160)
    route_network: str = Field(min_length=1, max_length=64)
    route_interface: str | None = Field(default=None, max_length=160)
    next_hop: str | None = Field(default=None, max_length=64)
    priority_kind: Literal["metric", "preference"] | None = None
    priority_value: int | None = Field(default=None, ge=0, le=4_294_967_295)


class ReachabilityScenarioPolicy(BaseModel):
    action: Literal["permit", "deny"]
    device_key: str = Field(min_length=1, max_length=160)
    interface_name: str | None = Field(default=None, max_length=160)
    insertion_index: int = Field(default=0, ge=0, le=100_000)
    vendor_rule: str | None = Field(default=None, max_length=20_000)
    template_id: str = Field(default="exact-service", min_length=1, max_length=80)
    traffic_target: Literal["forwarded", "router_local"] = "forwarded"


class ReachabilityScenarioRoute(BaseModel):
    action: Literal["add", "remove", "set_priority"]
    device_key: str = Field(min_length=1, max_length=160)
    route_network: str = Field(min_length=1, max_length=64)
    route_interface: str | None = Field(default=None, max_length=160)
    next_hop: str | None = Field(default=None, max_length=64)
    priority_kind: Literal["metric", "preference"] | None = None
    priority_value: int | None = Field(default=None, ge=0, le=4_294_967_295)


class ReachabilityChangeScenarioQuery(ReachabilityQuery):
    policy_only: bool = False
    route: ReachabilityScenarioRoute | None = None
    policy: ReachabilityScenarioPolicy


class ExternalWanGatewayRequest(BaseModel):
    node_id: str = Field(min_length=1, max_length=255)
    device_name: str = Field(default="", max_length=255)
    device_address: str = Field(default="", max_length=255)
    interface_name: str = Field(default="", max_length=255)
    interface_names: list[str] = Field(default_factory=list, max_length=32)
    slot: Literal["primary", "secondary"] = "primary"

    @field_validator("interface_names")
    @classmethod
    def validate_interface_names(cls, values: list[str]) -> list[str]:
        cleaned: list[str] = []
        for value in values:
            name = str(value).strip()
            if not name or len(name) > 255:
                raise ValueError("WAN interface names must be between 1 and 255 characters")
            if name not in cleaned:
                cleaned.append(name)
        return cleaned


class NetworkAirGapRequest(BaseModel):
    air_gapped: bool


class HostnameSelectionRequest(BaseModel):
    ip: str = Field(min_length=1, max_length=64)
    hostname: str = Field(min_length=1, max_length=253)
    source: Literal[
        "nmap", "dhcp", "dns", "lldp", "cdp", "config",
        "operator", "operator_input",
    ]


class HostnameBulkSelectionRequest(BaseModel):
    revision: str = ""
    source: Literal["nmap", "dhcp", "dns", "lldp", "cdp", "config"]


class HostnameScopeRuleRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    suffix: str = Field(min_length=1, max_length=254)
    scope_id: str | None = Field(default=None, max_length=100)
    expected_revision: int = Field(ge=0)


class ShortHostnameLeaseRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    evidence_id: str = Field(pattern=r"^[a-f0-9]{32}$")
    ordinal: int = Field(ge=1)


class ScopedHostnameDecisionRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    review_token: str = Field(pattern=r'^[a-f0-9]{64}$')
    action: Literal['approved', 'declined']
    request_id: str = Field(pattern=r'^[a-f0-9-]{32,36}$')
    reason: str = Field(min_length=1, max_length=500)
    replace: bool = False
    vyos_lease: ShortHostnameLeaseRequest | None = None


class ManualScopedHostnameRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scope_id: str = Field(min_length=1, max_length=200)
    hostname: str = Field(min_length=1, max_length=253)
    review_token: str = Field(pattern=r"^[a-f0-9]{64}$")
    request_id: str = Field(pattern=r"^[a-f0-9]{32}$")
    replace: bool = False


class CampaignSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=100)
    profile: str = Field(default="standard", min_length=1, max_length=100)
    profile_id: str | None = Field(default=None, max_length=128)
    profile_version: int | None = Field(default=None, ge=1)
    scan_options: ScanOptions | None = None
    created_by: str = Field(default="analyst", min_length=1, max_length=100)
    scheduled: bool = False
    scheduled_by: str | None = Field(default=None, max_length=100)
    terrain: list[TerrainSegment] = Field(min_length=1)
    manual_targets: list[str] = Field(default_factory=list)
    saved_network_ids: list[str] = Field(default_factory=list, max_length=100)
    reviewed_scope_associations: list[ReviewedScopeAssociation] = Field(default_factory=list, max_length=100)
    reviewed_mission_scopes: list[ReviewedMissionScope] = Field(default_factory=list, max_length=100)
    no_strike_mode: Literal["entered", "none"]
    no_strike: list[str] = Field(default_factory=list)
    chunking_enabled: bool = False
    chunk_size: int = Field(default=256, ge=1, le=4096)

    @field_validator("name")
    @classmethod
    def clean_campaign_name(cls, value: str) -> str:
        return value.strip()


class OsDecisionRequest(BaseModel):
    import_sha256: str | None = Field(default=None, pattern="^[0-9a-f]{64}$")
    scope_id: str | None = Field(default=None, min_length=1, max_length=128)
    expected_revision: int = Field(default=0, ge=0)
    ip: str = Field(min_length=1, max_length=64)
    mac: str | None = Field(default=None, max_length=32)


class OsOverrideRequest(OsDecisionRequest):
    os_name: str = Field(min_length=1, max_length=120)
    analyst: str = Field(min_length=1, max_length=100)
    reason: str = Field(min_length=1, max_length=500)
    scanner_os: str | None = Field(default=None, max_length=240)


class OsOverrideDeleteRequest(OsDecisionRequest):
    expected_revision: int = Field(ge=1)
    analyst: str = Field(min_length=1, max_length=100)
    reason: str = Field(min_length=1, max_length=500)


class OsInferenceReviewRequest(OsDecisionRequest):
    inference: dict
    status: Literal["confirmed", "dismissed", "investigate"]
    analyst: str = Field(min_length=1, max_length=100)
    reason: str = Field(min_length=1, max_length=500)


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class SavedAnalysisJobRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    request_token: str = Field(min_length=1, max_length=200)


class AutomatedNmapScopeCorrectionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    request_token: str = Field(min_length=1, max_length=200)
    reason: str = Field(min_length=1, max_length=500)
    confirmed: bool


class StorageCompactionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    plan_id: str = Field(pattern=r"^[0-9a-f]{64}$")
    confirmation: str = Field(min_length=1, max_length=100)


class ScanRecoveryResumeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    plan_digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    confirmation: str = Field(min_length=1, max_length=120)


class EmergencyStopClearRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(default="", max_length=100)
    password: str = Field(default="", max_length=256)


class PassiveRecoveryResumeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    plan_digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    confirmation: str = Field(min_length=1, max_length=120)


class RecoveryGateResumeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    plan_digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    confirmation: str = Field(min_length=1, max_length=120)


class NetworkScopeCreateRequest(BaseModel):
    label: str = Field(min_length=1, max_length=100)
    description: str = Field(default="", max_length=500)
    reason: str = Field(default="Scope created", min_length=1, max_length=500)


class NetworkScopeUpdateRequest(BaseModel):
    expected_version: int = Field(ge=1)
    label: str | None = Field(default=None, min_length=1, max_length=100)
    description: str | None = Field(default=None, max_length=500)
    reason: str = Field(min_length=1, max_length=500)


class NetworkScopeArchiveRequest(BaseModel):
    expected_version: int = Field(ge=1)
    reason: str = Field(min_length=1, max_length=500)


class CollectionSafetyReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scope_id: str = Field(min_length=1, max_length=200)
    expected_scope_version: int = Field(ge=1)
    expected_no_strike_revision: int = Field(ge=0)
    empty_no_strike_reviewed: bool = False
    reason: str = Field(min_length=1, max_length=500)


class MissionToolUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    expected_version: int = Field(ge=0)
    availability: Literal["available", "unavailable", "unknown"]
    version_text: str = Field(default="", max_length=120)
    access_method: str = Field(default="", max_length=500)
    notes: str = Field(default="", max_length=1000)
    reason: str = Field(min_length=1, max_length=500)


class NetworkOwnershipRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scope_id: str = Field(min_length=1, max_length=200)
    network: str = Field(min_length=1, max_length=64)
    classification: Literal["internal", "external", "unknown", "automatic"]
    expected_version: int = Field(ge=0, strict=True)
    reason: str = Field(min_length=1, max_length=500)


class MissionScopeUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    expected_version: int = Field(ge=0)
    nmap_coverage: Literal["available", "partial", "unavailable", "unknown"]
    arkime_coverage: Literal["available", "partial", "unavailable", "unknown"]
    kibana_coverage: Literal["available", "partial", "unavailable", "unknown"]
    config_coverage: Literal["available", "partial", "unavailable", "unknown"]
    nmap_authorization: Literal["authorized", "prohibited", "unknown"]
    device_evidence: Literal[
        "full_configuration", "partial_configuration", "command_output_only",
        "analyst_known_manual", "unavailable", "unknown",
    ]
    blind_spots: list[Literal[
        "no_passive_coverage", "missing_configuration", "unknown_nat",
        "partial_route_knowledge", "telemetry_gap", "stale_evidence",
        "unsupported_parser_field_mapping",
    ]] = Field(default_factory=list, max_length=7)
    notes: str = Field(default="", max_length=1000)
    reason: str = Field(min_length=1, max_length=500)


SpecialDeviceRoleKey = Enum(
    "SpecialDeviceRoleKey", {key: key for key in sorted(SPECIAL_ROLE_KEYS)}, type=str,
)


class SpecialDeviceRoleCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scope_id: str = Field(min_length=1, max_length=200)
    addresses: list[str] = Field(min_length=1, max_length=50)
    role_key: SpecialDeviceRoleKey
    custom_role: str = Field(default="", max_length=120)
    device_label: str = Field(default="", max_length=120)
    declared_ports: list[str] = Field(default_factory=list, max_length=50)
    declared_port_names: dict[str, str] | None = Field(default=None, max_length=50)
    declared_services: list[str] = Field(default_factory=list, max_length=50)
    reason: str = Field(min_length=1, max_length=500)


class SpecialDeviceRoleUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    expected_version: int = Field(ge=1)
    scope_id: str = Field(min_length=1, max_length=200)
    address: str = Field(min_length=1, max_length=64)
    role_key: SpecialDeviceRoleKey
    custom_role: str = Field(default="", max_length=120)
    device_label: str = Field(default="", max_length=120)
    declared_ports: list[str] = Field(default_factory=list, max_length=50)
    declared_port_names: dict[str, str] | None = Field(default=None, max_length=50)
    declared_services: list[str] = Field(default_factory=list, max_length=50)
    reason: str = Field(min_length=1, max_length=500)


class SpecialDeviceRoleRetireRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    expected_version: int = Field(ge=1)
    reason: str = Field(min_length=1, max_length=500)


class ArkimePullProfileRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=120)
    scope_id: str = Field(min_length=1, max_length=200)
    operator_sensor: str = Field(min_length=1, max_length=200)
    query_expression: str = Field(default="", max_length=2000)
    bounding_mode: Literal["first", "last", "both", "either"] = "both"
    cadence_minutes: int = Field(default=60, ge=5, le=1440)
    lookback_minutes: int = Field(default=60, ge=5, le=10080)
    overlap_minutes: int = Field(default=5, ge=0, le=1439)
    collection_delay_seconds: int = Field(default=60, ge=0, le=3600)
    enabled: bool = False


class ArkimePullEnabledRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool


class NmapScopeAssignmentRequest(BaseModel):
    expected_scope_version: int = Field(ge=1, strict=True)
    model_config = ConfigDict(extra="forbid")

    scope_id: str = Field(min_length=1, max_length=200)
    reason: str = Field(min_length=1, max_length=500)
    whole_artifact_confirmed: bool


class NmapScopeCorrectionRequest(BaseModel):
    expected_scope_version: int = Field(ge=1, strict=True)
    model_config = ConfigDict(extra="forbid")

    destination_scope_id: str = Field(min_length=1, max_length=200)
    reason: str = Field(min_length=1, max_length=500)
    whole_artifact_confirmed: bool


class DeviceScopeAssignmentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scope_id: str = Field(min_length=1, max_length=200)
    reason: str = Field(min_length=1, max_length=500)
    whole_collection_confirmed: bool


class DeviceScopeCorrectionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    destination_scope_id: str = Field(min_length=1, max_length=200)
    reason: str = Field(min_length=1, max_length=500)
    whole_collection_confirmed: bool


class EvidenceRetirementReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_family: Literal[
        "nmap_scan_run",
        "nmap_import",
        "device_collection",
        "arkime_sessions_import",
        "arkime_summary_import",
        "hostname_evidence_upload",
    ]
    encounter_id: str = Field(min_length=1, max_length=500)


class EvidenceRetirementConfirmRequest(EvidenceRetirementReviewRequest):
    reason: str = Field(min_length=3, max_length=500)
    confirmation: str = Field(min_length=1, max_length=700)
    review_token: str = Field(min_length=20, max_length=4096)


class AnalystUserRequest(BaseModel):
    username: str = Field(min_length=2, max_length=64)
    display_name: str = Field(min_length=1, max_length=100)
    role: Literal["admin", "analyst", "viewer", "individual"] = "individual"
    password: str = Field(min_length=12, max_length=256)


class AnalystUserStateRequest(BaseModel):
    disabled: bool


class AnalystPasswordResetRequest(BaseModel):
    password: str = Field(min_length=12, max_length=256)


class WorkspaceLayoutRequest(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    snapshot: dict
    layout_id: str | None = Field(default=None, max_length=64)
    expected_version: int | None = Field(default=None, ge=1)


class WorkspacePublishRequest(BaseModel):
    shared: bool


class ScanDraftRequest(BaseModel):
    snapshot: dict
    expected_version: int | None = Field(default=None, ge=0)


class InvestigationNoteRequest(BaseModel):
    title: str = Field(min_length=1, max_length=140)
    kind: Literal["folder", "note"] = "note"
    content: str = Field(default="", max_length=250_000)
    context: dict = Field(default_factory=dict)
    parent_id: str | None = Field(default=None, max_length=64)
    note_id: str | None = Field(default=None, max_length=64)
    expected_version: int | None = Field(default=None, ge=1)


class InvestigationNoteShareRequest(BaseModel):
    shared: bool
    expected_version: int = Field(ge=1)
    page: Literal["device", "nmap", "analyze", "hunt", "reach", "map"] | None = None
    branch_revision: str | None = Field(default=None, min_length=64, max_length=64)


class AnalystViewPreferenceRequest(BaseModel):
    snapshot: dict
    expected_version: int | None = Field(default=None, ge=0)


class AnalystShellPreferenceRequest(BaseModel):
    snapshot: dict


class AnalystSharedThemeRequest(BaseModel):
    source_theme_id: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=48)
    snapshot: dict


class AchievementUnlockRequest(BaseModel):
    context: dict = Field(default_factory=dict)


class AnalystFilterPresetRequest(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    snapshot: dict
    preset_id: str | None = Field(default=None, max_length=64)
    expected_version: int | None = Field(default=None, ge=1)


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def safe_name(value: str, fallback: str = "item") -> str:
    value = re.sub(r"[^A-Za-z0-9._-]+", "-", value.strip()).strip("-._")
    return value[:80] or fallback


def init_storage() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    IMPORT_DIR.mkdir(parents=True, exist_ok=True)
    PACKAGE_DIR.mkdir(parents=True, exist_ok=True)
    init_artifact_storage(DB_PATH)
    with connect_database(DB_PATH) as db:
        db.execute(
            """CREATE TABLE IF NOT EXISTS imports (
                sha256 TEXT PRIMARY KEY,
                filename TEXT NOT NULL,
                stored_path TEXT NOT NULL,
                imported_at TEXT NOT NULL,
                analysis_json TEXT NOT NULL
            )"""
        )
        columns = {
            row[1] for row in db.execute("PRAGMA table_info(imports)").fetchall()
        }
        if "metadata_json" not in columns:
            db.execute(
                "ALTER TABLE imports ADD COLUMN metadata_json TEXT NOT NULL DEFAULT '{}'"
            )
    init_os_override_storage(DB_PATH)


def parse_networks(entries: list[str], label: str) -> list[ipaddress.IPv4Network]:
    networks: list[ipaddress.IPv4Network] = []
    for raw in entries:
        for token in re.split(r"[\s,]+", raw.strip()):
            if not token:
                continue
            try:
                network = ipaddress.ip_network(token, strict=False)
            except ValueError as exc:
                raise ValueError(f"Invalid {label} entry: {token}") from exc
            if network.version != 4:
                raise ValueError(f"IPv6 is not supported in this release: {token}")
            networks.append(network)
    if not networks:
        raise ValueError(f"At least one {label} entry is required")
    return list(ipaddress.collapse_addresses(networks))


def addresses_for(networks: list[ipaddress.IPv4Network]) -> list[str]:
    # Nmap treats a CIDR as its complete address range. Range environments also
    # commonly assign addresses traditionally called network/broadcast, so keep
    # every address and make no-strike subtraction operate on the same universe.
    estimated = sum(network.num_addresses for network in networks)
    if estimated > MAX_EXPANDED_ADDRESSES:
        raise ValueError(
            f"This campaign expands to {estimated:,} usable addresses; the current safety limit is "
            f"{MAX_EXPANDED_ADDRESSES:,}. Split it into smaller campaigns."
        )
    result: list[str] = []
    for network in networks:
        result.extend(str(address) for address in network)
    return result


def resolve_campaign_profile(spec: CampaignSpec) -> dict:
    if spec.profile_id:
        profile = get_scan_profile(spec.profile_id, spec.profile_version)
        if profile is None:
            raise ValueError("The selected saved profile version does not exist")
        return profile
    if spec.scan_options is not None:
        return {
            "profile_id": "inline-custom",
            "version": 1,
            "name": spec.profile if spec.profile not in LEGACY_PROFILE_IDS else "Custom",
            "settings": spec.scan_options.normalized(),
        }
    profile_id = LEGACY_PROFILE_IDS.get(spec.profile, spec.profile)
    profile = get_scan_profile(profile_id, 1)
    if profile is None:
        raise ValueError(f"Unknown scan profile: {spec.profile}")
    return profile


def scan_flags(profile: str, scan_options: dict | None = None) -> list[str]:
    if scan_options is not None:
        return build_nmap_flags(scan_options)
    profile_id = LEGACY_PROFILE_IDS.get(profile, profile)
    saved = get_scan_profile(profile_id, 1)
    if saved is None:
        raise ValueError(f"Unknown scan profile: {profile}")
    return build_nmap_flags(saved["settings"])


def sha256_bytes(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def validate_campaign(
    spec: CampaignSpec, global_state: dict | None = None
) -> tuple[list[str], list[tuple[str, list[str]]]]:
    if spec.no_strike_mode == "entered" and not spec.no_strike:
        raise ValueError("No-strike mode is 'entered', but the no-strike list is empty")
    if spec.no_strike_mode == "none" and spec.no_strike:
        raise ValueError("Choose 'entered' when supplying no-strike addresses")

    global_state = global_state or get_global_no_strike(DB_PATH)
    additional = normalize_ipv4_networks(spec.no_strike, "no-strike") if spec.no_strike else []
    effective_entries = normalize_ipv4_networks(
        [*global_state["entries"], *additional], "no-strike"
    ) if global_state["entries"] or additional else []
    blocked_networks = (
        parse_networks(effective_entries, "no-strike") if effective_entries else []
    )

    seen_names: set[str] = set()
    segments: list[tuple[str, list[str]]] = []
    total = 0
    for segment in spec.terrain:
        segment_slug = safe_name(segment.name, "segment")
        if segment_slug.lower() in seen_names:
            raise ValueError(f"Terrain segment names must be unique: {segment.name}")
        seen_names.add(segment_slug.lower())
        target_addresses = addresses_for(parse_networks(segment.targets, "terrain"))
        allowed = [
            address for address in target_addresses
            if not any(ipaddress.ip_address(address) in network for network in blocked_networks)
        ]
        if not allowed:
            raise ValueError(f"No scannable addresses remain in terrain segment: {segment.name}")
        total += len(allowed)
        if total > MAX_EXPANDED_ADDRESSES:
            raise ValueError(f"Campaign exceeds the {MAX_EXPANDED_ADDRESSES:,}-address safety limit")
        segments.append((segment_slug, allowed))
    return effective_entries, segments


def campaign_chunking_enabled(spec: CampaignSpec) -> bool:
    """Honor explicit opt-in while preserving older API requests with chunk_size."""
    legacy_chunk_request = (
        "chunk_size" in spec.model_fields_set
        and "chunking_enabled" not in spec.model_fields_set
    )
    return spec.chunking_enabled or legacy_chunk_request


def _certify_campaign_mission_on_connection(spec: CampaignSpec, db) -> dict:
    """Resolve one portable review while the caller owns the write transaction."""
    submitted_targets = normalize_ipv4_networks(
        [target for segment in spec.terrain for target in segment.targets], "target"
    )
    reviewed_associations = [
        item.model_dump() for item in spec.reviewed_scope_associations
    ]
    reviewed_mission = [item.model_dump() for item in spec.reviewed_mission_scopes]
    current_saved_targets = []
    for saved_network_id in dict.fromkeys(spec.saved_network_ids):
        row = db.execute(
            "SELECT cidr, active FROM saved_networks WHERE saved_network_id = ?",
            (saved_network_id,),
        ).fetchone()
        if row is None or not bool(row[1]):
            raise MissionEnvironmentConflict(
                "A selected Saved Network was removed or changed; review the package again"
            )
        current_saved_targets.append(str(row[0]))
    explicit_selection = bool(spec.saved_network_ids or spec.manual_targets)
    manual_targets = list(spec.manual_targets) if explicit_selection else submitted_targets
    if explicit_selection:
        expected_targets = normalize_ipv4_networks(
            [*current_saved_targets, *manual_targets], "target"
        )
        if expected_targets != submitted_targets:
            raise MissionEnvironmentConflict(
                "Package targets changed after review; review the Saved Networks again"
            )
    context = resolve_reviewed_scope_context(
        db,
        saved_network_ids=list(spec.saved_network_ids),
        manual_targets=manual_targets,
        reviewed_associations=reviewed_associations,
    )
    _setup, context = bind_collection_scope_context_on_connection(
        db,
        context=context,
        saved_network_ids=list(spec.saved_network_ids),
    )
    return resolve_collection_mission_review(
        db,
        saved_network_ids=list(spec.saved_network_ids),
        manual_targets=manual_targets,
        reviewed_scopes=reviewed_mission,
        collection_scope_id=(context or {}).get("scope_id"),
    )


def certify_campaign_mission(spec: CampaignSpec) -> dict:
    """Bind a portable preview/package to the exact reviewed Saved Networks."""
    init_poc_storage(DB_PATH)
    with connect_database(DB_PATH) as db:
        db.execute("BEGIN IMMEDIATE")
        return _certify_campaign_mission_on_connection(spec, db)


def build_scan_plan(
    spec: CampaignSpec, global_state: dict | None = None
) -> tuple[list[str], list[str], list[dict]]:
    no_strike, segments = validate_campaign(spec, global_state)
    profile = resolve_campaign_profile(spec)
    settings = profile["settings"]
    use_fping = settings.get("discovery_mode") == "fping"
    split_protocols = requires_split_protocol_phases(settings)
    if split_protocols:
        flags: list[str] = []
        phase_flags = [
            {
                "protocol": protocol,
                "flags": build_phase_nmap_flags(
                    settings, protocol, pre_discovered=use_fping
                ),
            }
            for protocol in ("tcp", "udp")
        ]
    else:
        flags = build_nmap_flags(settings)
        phase_flags = [{"protocol": str(settings.get("protocol") or "tcp"), "flags": flags}]
    chunks: list[dict] = []
    chunk_number = 0
    chunking_enabled = campaign_chunking_enabled(spec)
    for segment_name, addresses in segments:
        addresses_per_scan = spec.chunk_size if chunking_enabled else len(addresses)
        for start in range(0, len(addresses), addresses_per_scan):
            chunk_number += 1
            chunk_addresses = addresses[start:start + addresses_per_scan]
            stem = f"{chunk_number:03d}-{segment_name}"
            target_path = f"targets/{stem}.txt"
            alive_path = f"results/{stem}-fping-alive.txt"
            fping_log_path = f"results/{stem}-fping-stderr.txt"
            nmap_target_path = alive_path if use_fping else target_path
            nmap_phases = []
            for phase in phase_flags:
                protocol = phase["protocol"]
                output_path = (
                    f"results/{stem}-{protocol}.xml"
                    if split_protocols
                    else f"results/{stem}.xml"
                )
                common = (
                    f"{' '.join(phase['flags'])} -iL {nmap_target_path} "
                    f"--excludefile no-strike.txt -oX {output_path}"
                )
                nmap_phases.append({
                    "protocol": protocol,
                    "flags": list(phase["flags"]),
                    "output_file": output_path,
                    "linux_command": f"sudo nmap {common}",
                    "windows_command": f"nmap {common}",
                })
            output_files = [phase["output_file"] for phase in nmap_phases]
            linux_nmap = "; ".join(phase["linux_command"] for phase in nmap_phases)
            windows_nmap = " & ".join(phase["windows_command"] for phase in nmap_phases)
            if use_fping:
                linux_command = (
                    f"fping -a -f {target_path} > {alive_path} 2> {fping_log_path} || [ $? -eq 1 ]; "
                    f"if [ -s {alive_path} ]; then {linux_nmap}; else echo 'No responsive hosts in {target_path}'; fi"
                )
                windows_command = (
                    f"fping -a -f {target_path} > {alive_path} 2> {fping_log_path} & "
                    f"for %%A in ({alive_path}) do if %%~zA GTR 0 ({windows_nmap})"
                )
            else:
                linux_command = linux_nmap
                windows_command = windows_nmap
            chunks.append({
                "number": chunk_number,
                "terrain_segment": segment_name,
                "stem": stem,
                "target_file": target_path,
                "output_file": output_files[0],
                "output_files": output_files,
                "nmap_phases": nmap_phases,
                "addresses": chunk_addresses,
                "linux_command": linux_command,
                "windows_command": windows_command,
                "discovery_mode": "fping" if use_fping else "nmap",
                "fping_alive_file": alive_path if use_fping else None,
                "fping_log_file": fping_log_path if use_fping else None,
            })
    return no_strike, flags, chunks


def build_package(spec: CampaignSpec) -> tuple[str, bytes]:
    if spec.scheduled and not (spec.scheduled_by or "").strip():
        raise ValueError("Scheduled packages must retain the scheduler identity")
    mission_review = certify_campaign_mission(spec)
    global_state = get_global_no_strike(DB_PATH)
    no_strike, flags, scan_plan = build_scan_plan(spec, global_state)
    global_no_strike = global_state["entries"]
    additional_no_strike = (
        normalize_ipv4_networks(spec.no_strike, "no-strike") if spec.no_strike else []
    )
    profile = resolve_campaign_profile(spec)
    moment = datetime.now(timezone.utc)
    created_at = moment.replace(microsecond=0).isoformat()
    display_name = scan_display_name(spec.name, scheduled=spec.scheduled, when=moment)
    files: dict[str, bytes] = {}
    chunks: list[dict] = []
    unix_lines = ["#!/usr/bin/env bash", "set -euo pipefail", "mkdir -p results"]
    windows_lines = ["@echo off", "if not exist results mkdir results"]

    package_no_strike = [
        str(network.network_address) if network.prefixlen == 32 else str(network)
        for network in (
            ipaddress.ip_network(entry, strict=False) for entry in no_strike
        )
    ]
    no_strike_text = "\n".join(package_no_strike) + ("\n" if package_no_strike else "")
    files["no-strike.txt"] = no_strike_text.encode()

    for chunk in scan_plan:
        target_content = ("\n".join(chunk["addresses"]) + "\n").encode()
        files[chunk["target_file"]] = target_content
        unix_lines.append(chunk["linux_command"])
        windows_lines.append(chunk["windows_command"])
        chunks.append({
            "number": chunk["number"],
            "terrain_segment": chunk["terrain_segment"],
            "target_file": chunk["target_file"],
            "output_file": chunk["output_file"],
            "output_files": chunk["output_files"],
            "nmap_phases": [
                {
                    "protocol": phase["protocol"],
                    "flags": phase["flags"],
                    "output_file": phase["output_file"],
                }
                for phase in chunk["nmap_phases"]
            ],
            "address_count": len(chunk["addresses"]),
            "target_sha256": sha256_bytes(target_content),
        })

    files["run-linux.sh"] = ("\n".join(unix_lines) + "\n").encode()
    files["run-windows.cmd"] = ("\r\n".join(windows_lines) + "\r\n").encode()
    files["results/.keep"] = b""

    manifest = {
        "schema_version": 2,
        "application_version": APP_VERSION,
        "build_id": BUILD_ID,
        "build_commit": BUILD_COMMIT,
        "campaign": spec.name,
        "display_name": display_name,
        "created_at": created_at,
        "created_by": spec.created_by,
        "scheduled": spec.scheduled,
        "scheduled_by": spec.scheduled_by,
        "executed_by": spec.created_by,
        "execution_method": "generated_package",
        "saved_network_ids": list(spec.saved_network_ids),
        "manual_targets": list(spec.manual_targets),
        "reviewed_scope_associations": [
            item.model_dump() for item in spec.reviewed_scope_associations
        ],
        "reviewed_mission_scopes": [
            item.model_dump() for item in spec.reviewed_mission_scopes
        ],
        "mission_environment_review": mission_review,
        "profile": profile["name"],
        "profile_id": profile["profile_id"],
        "profile_version": profile["version"],
        "profile_settings": profile["settings"],
        "nmap_flags": flags,
        "execution_mode": (
            "split_protocol_phases"
            if requires_split_protocol_phases(profile["settings"])
            else "single_command"
        ),
        "nmap_phase_flags": [
            {"protocol": phase["protocol"], "flags": phase["flags"]}
            for phase in (scan_plan[0]["nmap_phases"] if scan_plan else [])
        ],
        "discovery_mode": profile["settings"].get("discovery_mode", "nmap"),
        "traceroute": bool(profile["settings"].get("traceroute", False)),
        "dns_resolution_disabled": True,
        "no_strike_mode": spec.no_strike_mode,
        "no_strike_count": len(no_strike),
        "global_no_strike": global_no_strike,
        "global_no_strike_count": len(global_no_strike),
        "additional_no_strike": additional_no_strike,
        "global_no_strike_revision": global_state["revision"],
        "global_no_strike_as_of": global_state["updated_at"],
        "safety_snapshot": "static_at_generation",
        "no_strike_sha256": sha256_bytes(files["no-strike.txt"]),
        "chunking_enabled": campaign_chunking_enabled(spec),
        "chunk_size": spec.chunk_size,
        "chunks": chunks,
        "coverage": {
            **scan_coverage(profile["settings"]),
            "terrain": [segment.model_dump() for segment in spec.terrain],
            "address_count": sum(chunk["address_count"] for chunk in chunks),
            "no_strike_count": len(no_strike),
            "profile_id": profile["profile_id"],
            "profile_name": profile["name"],
            "profile_version": profile["version"],
        },
    }
    files["manifest.json"] = json.dumps(manifest, indent=2).encode() + b"\n"
    readme = f"""# {spec.name} Nmap scan package

Profile: {profile['name']} v{profile['version']}
Created: {manifest['created_at']}
Chunks: {len(chunks)}

## Certification

- DNS resolution is disabled (`-n`).
- Host discovery: `{profile['settings'].get('discovery_mode', 'nmap')}`.
- Nmap traceroute collection: `{'enabled' if profile['settings'].get('traceroute') else 'disabled'}`.
- Every target file has had the certified no-strike addresses removed.
- Every command also uses `--excludefile no-strike.txt` as a second safeguard.
- This package is a static safety snapshot certified at generation time against
  global No-Strike revision {global_state['revision']}. Regenerate it after the
  shared No-Strike list changes.
- Mission Environment was reviewed at generation time with decision
  `{mission_review['decision']}`. Regenerate this package after a Saved Network,
  Network Scope, or Mission Environment declaration changes.
- TCP + UDP top-port scopes run as independent TCP and UDP phases so each selected count is preserved.
- Chunks never mix terrain segments.
- This application generated these commands; it did not execute Nmap.

## Run

Linux: `chmod +x run-linux.sh && ./run-linux.sh`

Windows: run `run-windows.cmd` from a terminal with Nmap available. FPING-enabled
profiles also require an `fping` executable on the command path.

Return the completed XML files from `results/` to the analyzer.
"""
    files["README.md"] = readme.encode()

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for path, content in files.items():
            info = zipfile.ZipInfo(path)
            info.date_time = datetime.now().timetuple()[:6]
            info.external_attr = (0o755 if path == "run-linux.sh" else 0o644) << 16
            archive.writestr(info, content)
    return f"{display_name}.zip", buffer.getvalue()


def classify_os_group(
    os_name: str,
    os_vendor: str,
    os_family: str,
    device_type: str,
    ports: list[dict],
) -> tuple[str, str, str]:
    """Return a practical family/role group and the evidence used for the role."""
    text = " ".join((os_name, os_vendor, os_family, device_type)).lower()
    if any(word in text for word in ("router", "switch", "firewall", "access point", "printer", "network device")):
        return "Network", "Appliance", "Nmap device classification"
    if "windows" in text or "microsoft" in text:
        family = "Windows"
    elif "linux" in text:
        family = "Linux"
    elif any(word in text for word in ("freebsd", "openbsd", "netbsd", " bsd")):
        family = "BSD"
    elif any(word in text for word in ("mac os", "macos", "darwin", "apple")):
        family = "macOS"
    elif any(word in text for word in ("solaris", "aix", "unix")):
        family = "Unix"
    else:
        family = "Unknown"

    server_ports = {25, 53, 88, 110, 143, 389, 464, 465, 587, 636, 993, 995, 1433, 1521, 2049, 3268, 3269, 3306, 5432, 6379}
    server_services = {
        "domain", "smtp", "ldap", "ldaps", "kerberos", "mysql", "postgresql",
        "ms-sql-s", "oracle", "nfs", "imap", "imaps", "pop3", "pop3s",
    }
    service_text = " ".join(
        f"{port.get('service', '')} {port.get('product', '')}" for port in ports
    ).lower()
    port_ids = {port["port"] for port in ports}
    explicit_server = "server" in text
    infrastructure_service = bool(port_ids & server_ports) or any(
        service in server_services for service in (port.get("service", "").lower() for port in ports)
    )
    web_server = any(product in service_text for product in ("apache", "nginx", "iis", "tomcat"))
    unix_web_service = family in {"Linux", "BSD", "Unix"} and bool(
        port_ids & {80, 443, 8000, 8006, 8080, 8443}
    )
    platform_server = any(
        product in service_text for product in ("proxmox", "uvicorn", "gunicorn", "kubernetes")
    )
    if explicit_server:
        role, basis = "Server", "Nmap OS/device classification"
    elif infrastructure_service or web_server or unix_web_service or platform_server:
        role, basis = "Server", "Server-oriented open services"
    elif family in {"Windows", "Linux", "BSD", "macOS", "Unix"}:
        role, basis = "Workstation", "No server-oriented services detected"
    else:
        role, basis = "Unclassified", "Insufficient OS evidence"
    return family, role, basis


def parse_xml(content: bytes) -> dict:
    try:
        root = ET.fromstring(content)
    except ET.ParseError as exc:
        raise ValueError(f"Invalid XML: {exc}") from exc
    if root.tag != "nmaprun":
        raise ValueError("This file is XML, but its root element is not <nmaprun>")

    finished = root.find("./runstats/finished")
    hosts_stats = root.find("./runstats/hosts")
    warnings: list[str] = []
    if finished is None:
        warnings.append("The XML does not contain completed run statistics")

    coverage = nmap_xml_coverage(root)
    hosts: list[dict] = []
    reported_up_hosts: list[dict] = []
    assumed_up_count = 0
    port_frequency: Counter[tuple[str, int]] = Counter()
    peer_groups: defaultdict[str, list[str]] = defaultdict(list)
    for host in root.findall("host"):
        state_node = host.find("status")
        state = state_node.get("state", "unknown") if state_node is not None else "unknown"
        state_reason = state_node.get("reason", "") if state_node is not None else ""
        state_reason_ttl = state_node.get("reason_ttl", "") if state_node is not None else ""
        ipv4 = ""
        mac = ""
        vendor = ""
        for address in host.findall("address"):
            if address.get("addrtype") == "ipv4":
                ipv4 = address.get("addr", "")
            elif address.get("addrtype") == "mac":
                mac = address.get("addr", "")
                vendor = address.get("vendor", "")

        hostnames = [
            node.get("name", "")
            for node in host.findall("./hostnames/hostname")
            if node.get("name")
        ]

        osmatch = host.find("./os/osmatch")
        os_name = osmatch.get("name", "") if osmatch is not None else ""
        osclass = host.find("./os/osmatch/osclass")
        device_type = osclass.get("type", "") if osclass is not None else ""
        os_vendor = osclass.get("vendor", "") if osclass is not None else ""
        os_family = osclass.get("osfamily", "") if osclass is not None else ""
        os_generation = osclass.get("osgen", "") if osclass is not None else ""
        ports: list[dict] = []
        observed_ports: list[dict] = []
        open_port_ids: list[int] = []
        for port in host.findall("./ports/port"):
            state_element = port.find("state")
            if state_element is None:
                continue
            port_id = int(port.get("portid", "0"))
            service = port.find("service")
            service_name = service.get("name", "unknown") if service is not None else "unknown"
            product = service.get("product", "") if service is not None else ""
            version = service.get("version", "") if service is not None else ""
            reason = state_element.get("reason", "")
            observation = {
                "port": port_id,
                "protocol": port.get("protocol", ""),
                "state": state_element.get("state", "unknown"),
                "service": service_name,
                "product": product,
                "version": version,
                "reason": reason,
            }
            observed_ports.append(observation)
            if observation["state"] != "open":
                continue
            ports.append(dict(observation))
            open_port_ids.append(port_id)
            port_frequency[(port.get("protocol", ""), port_id)] += 1

        presence_status, presence_detail = nmap_host_presence(host)
        signature = ",".join(
            f"{port['port']}/{port['protocol']}" for port in sorted(
                ports, key=lambda item: (item["port"], item["protocol"])
            )
        ) or "no-open-ports"
        if ipv4 and presence_status == "confirmed":
            peer_groups[signature].append(ipv4)
        family, role, classification_basis = classify_os_group(
            os_name, os_vendor, os_family, device_type, ports
        )
        trace_node = host.find("trace")
        trace = None
        if trace_node is not None:
            trace = {
                "port": trace_node.get("port", ""),
                "protocol": trace_node.get("proto", ""),
                "hops": [
                    {
                        "ttl": int(hop.get("ttl", "0") or 0),
                        "rtt": hop.get("rtt", ""),
                        "ip": hop.get("ipaddr", ""),
                        "hostname": hop.get("host", ""),
                    }
                    for hop in trace_node.findall("hop")
                    if hop.get("ipaddr")
                ],
            }
        host_record = {
            "ip": ipv4,
            "hostname": hostnames[0] if hostnames else "",
            "hostnames": hostnames,
            "state": state,
            "state_reason": state_reason,
            "state_reason_ttl": state_reason_ttl,
            "presence_status": presence_status,
            "presence_detail": presence_detail,
            "mac": mac,
            "vendor": vendor,
            "os": os_name,
            "device_type": device_type,
            "os_vendor": os_vendor,
            "os_family": os_family,
            "os_generation": os_generation,
            "os_group": f"{family} {role}" if role != "Unclassified" else "Unclassified",
            "classification_basis": classification_basis,
            "ports": ports,
            "observed_ports": observed_ports,
            # Retain coverage beside the host that was actually present in this
            # XML so grouped scans cannot borrow proof from another file.
            "scan_coverages": [
                {**coverage, "host_timed_out": True}
                if (root.get("nct_source") != "protocol-phase-merge"
                    and host.get("timedout", "").lower() in {"true", "1"}) else coverage
            ],
            "trace": trace,
        }
        host_record["os_inference"] = infer_os_identity(host_record)
        if state == "up":
            reported_up_hosts.append(host_record)
        if presence_status == "confirmed":
            hosts.append(host_record)
        elif presence_status == "assumed":
            assumed_up_count += 1

    hosts.sort(key=lambda item: ip_sort_key(item.get("ip") or item.get("hostname")))
    up_hosts = [host for host in hosts if host["state"] == "up"]
    reported_total = int(hosts_stats.get("total", "0")) if hosts_stats is not None else len(hosts)
    discovery_reason_counts = Counter(
        host["state_reason"] for host in reported_up_hosts if host.get("state_reason")
    )
    reset_discovered = sum(
        count
        for reason, count in discovery_reason_counts.items()
        if "reset" in reason.lower()
    )
    mac_count = sum(1 for host in hosts if host["mac"])
    nearly_every_target_up = (
        reported_total >= 64
        and len(reported_up_hosts) >= math.ceil(reported_total * 0.95)
    )
    reset_dominated = (
        reset_discovered >= 16
        and reset_discovered >= math.ceil(max(1, len(reported_up_hosts)) * 0.50)
    )
    if nearly_every_target_up and mac_count == 0 and reset_dominated:
        warnings.append(
            "Scan-quality warning: nearly every target was reported up, no MAC addresses "
            f"were observed, and {reset_discovered} hosts were marked up by TCP reset "
            "responses. A translated or proxying path such as Docker Desktop NAT may be "
            "creating false-positive host discovery. Prefer FPING pre-scan or a directly "
            "attached Linux analyzer."
        )
    if assumed_up_count:
        warnings.append(
            f"Nmap -Pn assumed {assumed_up_count} target"
            f"{'s' if assumed_up_count != 1 else ''} up so it could attempt the scan. "
            f"Only {len(up_hosts)} target{'s' if len(up_hosts) != 1 else ''} returned "
            "direct response evidence. Silent targets are retained in the original XML "
            "but are not counted as confirmed live hosts."
        )
    grouped_hosts: defaultdict[str, list[dict]] = defaultdict(list)
    for host in up_hosts:
        grouped_hosts[host["os_group"]].append(host)

    os_groups: list[dict] = []
    for group_name, members in sorted(grouped_hosts.items()):
        port_members: defaultdict[tuple[str, int], list[dict]] = defaultdict(list)
        port_examples: dict[tuple[str, int], dict] = {}
        for host in members:
            seen_on_host: set[tuple[str, int]] = set()
            for port in host["ports"]:
                key = (port["protocol"], port["port"])
                port_examples.setdefault(key, port)
                if key not in seen_on_host:
                    port_members[key].append(host)
                    seen_on_host.add(key)

        outlier_limit = max(1, math.ceil(len(members) * 0.20))
        outlier_keys = {
            key for key, values in port_members.items()
            if len(members) >= 2 and len(values) <= outlier_limit
        }
        for host in members:
            for port in host["ports"]:
                key = (port["protocol"], port["port"])
                port["outlier"] = key in outlier_keys
                port["group_host_count"] = len(members)
                port["group_port_host_count"] = len(port_members[key])

        outlying_ports = []
        for key in sorted(outlier_keys, key=lambda value: (value[1], value[0])):
            example = port_examples[key]
            affected = port_members[key]
            outlying_ports.append({
                "port": key[1],
                "protocol": key[0],
                "service": example.get("service", "unknown"),
                "product": example.get("product", ""),
                "host_count": len(affected),
                "group_host_count": len(members),
                "prevalence_percent": round((len(affected) / len(members)) * 100, 1),
                "hosts": [host["ip"] for host in affected if host["ip"]],
            })
        os_groups.append({
            "name": group_name,
            "host_count": len(members),
            "outlier_limit": outlier_limit,
            "outlying_ports": outlying_ports,
        })

    rare_ports = [
        {"protocol": key[0], "port": key[1], "host_count": count}
        for key, count in sorted(port_frequency.items(), key=lambda item: (item[0][1], item[0][0]))
        if count <= max(1, len(up_hosts) // 10)
    ]
    return {
        "scanner": root.get("scanner", "nmap"),
        "nmap_version": root.get("version", ""),
        "started": root.get("startstr", ""),
        "finished": finished.get("timestr", "") if finished is not None else "",
        "reported_total": reported_total,
        "reported_up_count": len(reported_up_hosts),
        "assumed_up_count": assumed_up_count,
        "host_count": len(hosts),
        "up_count": len(up_hosts),
        "mac_count": mac_count,
        "discovery_reason_counts": dict(sorted(discovery_reason_counts.items())),
        "coverage": coverage,
        "warnings": warnings,
        "hosts": hosts,
        "peer_groups": [
            {"open_ports": signature, "hosts": sorted(values, key=ip_sort_key)}
            for signature, values in sorted(peer_groups.items())
        ],
        "os_groups": os_groups,
        "rare_ports": rare_ports,
    }


def _new_scheduler_thread(stop_event: threading.Event) -> threading.Thread:
    return threading.Thread(
        target=schedule_worker,
        args=(stop_event,),
        daemon=True,
        name="scan-scheduler",
    )


@asynccontextmanager
async def lifespan(_: FastAPI):
    begin_startup()
    background_workers_started = False
    scheduler_stop = None
    scheduler_thread = None
    scheduler_thread_started = False
    runtime_trends_started = False
    writer_guard = None
    startup_succeeded = False
    primary_error: BaseException | None = None
    collection_enabled = False
    schema_migration = None
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        collection_enabled = active_collection_enabled()
        from app.receipt_protection import startup as check_receipt_history
        check_receipt_history(DB_PATH, DATA_DIR)
        writer_guard = acquire_application_writer_guard(DB_PATH)
        configure_database(DB_PATH)
        schema_migration = begin_schema_migration(DB_PATH)
        init_storage()
        init_poc_storage(DB_PATH)
        retire_legacy_scan_analysis_cache(DB_PATH)
        init_device_analysis_storage(DB_PATH)
        init_device_collection_authority_storage(DB_PATH)
        init_device_collection_profile_storage(DB_PATH)
        init_device_observation_storage(DB_PATH)
        init_derived_result_storage(DB_PATH)
        init_pipeline_intake_storage(DB_PATH)
        init_device_vlan_observation_storage(DB_PATH)
        init_work_coordination_storage(DB_PATH)
        init_device_contact_work_storage(DB_PATH)
        init_derived_job_storage(DB_PATH)
        init_auth_storage(DB_PATH)
        init_achievement_storage(DB_PATH)
        init_workspace_storage(DB_PATH)
        init_scan_collaboration_storage(DB_PATH)
        init_note_storage(DB_PATH)
        init_view_preference_storage(DB_PATH)
        init_shell_preference_storage(DB_PATH)
        init_network_semantics_storage(DB_PATH)
        init_host_identity_storage(DB_PATH)
        init_exposure_report_storage(DB_PATH)
        init_evidence_scope_assignment_storage(DB_PATH)
        init_automated_nmap_foundation_storage(DB_PATH)
        init_automated_nmap_scope_correction_storage(DB_PATH)
        init_mission_environment_storage(DB_PATH)
        init_arkime_evidence_storage(DB_PATH)
        init_arkime_summary_storage(DB_PATH)
        init_arkime_connector_storage(DB_PATH)
        init_arkime_history_storage(DB_PATH)
        init_searchsploit_storage(DB_PATH)
        init_storage_health_storage(DB_PATH)
        init_evidence_retirement_storage(DB_PATH)
        complete_schema_migration(DB_PATH, schema_migration)
        while schema_migration is not None and 9 <= schema_migration.target_schema_version < WRITABLE_SCHEMA_VERSION:
            schema_migration = begin_schema_migration(DB_PATH)
            complete_schema_migration(DB_PATH, schema_migration)
        require_retirement_startup_ready(DB_PATH, DATA_DIR)
        from app.evidence_library import rebuild_device_index
        rebuild_device_index(DB_PATH, CONFIG_DIR)
        compaction_recovery = recover_incomplete_compactions(DB_PATH)
        scan_recovery = recovery_pause(DATA_DIR)
        if scan_recovery is None:
            scan_plan = diagnose_scan_work(DB_PATH)
            if scan_plan.get("blockers") or scan_plan.get("affected_count"):
                scan_recovery = pause_for_diagnosis(
                    DATA_DIR,
                    scan_plan,
                    "NCT detected unfinished or contradictory saved work during startup",
                )
        if not storage_maintenance_paused(DATA_DIR):
            resume_storage_jobs()
        background_workers_started = not compaction_recovery.get("recovery_required")
        if background_workers_started:
            if not device_contact_paused(DATA_DIR):
                recover_interrupted_device_collections(CONFIG_DIR)
                reconcile_device_evidence_catalog(DB_PATH, CONFIG_DIR)
            if collection_enabled and recover_cancelled_status_files(DB_PATH, DATA_DIR):
                resume_scan_workers()
            if not local_processing_paused(DATA_DIR):
                recover_missing_automated_nmap_intents(DB_PATH)
                recover_outdated_device_summary_jobs(DB_PATH)
                resume_derived_job_worker()
                recover_interrupted_derived_jobs(DB_PATH)
                start_derived_job_worker(DB_PATH, DATA_DIR)
            if not passive_contact_paused(DATA_DIR):
                recover_interrupted_pulls(DB_PATH)
                start_arkime_pull_worker(DB_PATH)
            if collection_enabled:
                if not cancellation_review_required() and not scan_contact_paused(DATA_DIR):
                    recover_scheduler_state()
                scheduler_stop = threading.Event()
                scheduler_thread = _new_scheduler_thread(scheduler_stop)
                scheduler_thread.start()
                scheduler_thread_started = True
        runtime_trends_started = start_runtime_trends()
        mark_ready()
        startup_succeeded = True
        yield
    except BaseException as exc:
        primary_error = exc
        fail_schema_migration(DB_PATH, schema_migration, exc)
        mark_failed()
        raise
    finally:
        if writer_guard is not None:
            if startup_succeeded:
                begin_shutdown()
            shutdown_clean = True
            if scheduler_stop is not None:
                scheduler_stop.set()
            if scheduler_thread_started and scheduler_thread is not None:
                scheduler_thread.join(timeout=2)
                shutdown_clean = (not scheduler_thread.is_alive()) and shutdown_clean
            try:
                shutdown_clean = stop_storage_jobs() and shutdown_clean
            except BaseException:
                shutdown_clean = False
            try:
                shutdown_clean = stop_schedule_batch_workers() and shutdown_clean
            except BaseException:
                shutdown_clean = False
            try:
                shutdown_clean = stop_scan_workers() and shutdown_clean
            except BaseException:
                shutdown_clean = False
            if runtime_trends_started:
                try:
                    shutdown_clean = stop_runtime_trends() and shutdown_clean
                except BaseException:
                    shutdown_clean = False
            if background_workers_started:
                try:
                    shutdown_clean = stop_arkime_pull_worker() and shutdown_clean
                except BaseException:
                    shutdown_clean = False
                try:
                    shutdown_clean = stop_derived_job_worker(DB_PATH) and shutdown_clean
                except BaseException:
                    shutdown_clean = False
            if shutdown_clean:
                writer_guard.release()
                if startup_succeeded and primary_error is None:
                    mark_stopped()
                elif primary_error is not None:
                    mark_failed()
            else:
                # Keep the descriptor and its lock alive until process exit. Releasing
                # while a local worker may still write would let another pod start.
                mark_failed()
                if primary_error is None:
                    raise RuntimeError(
                        "NCT shutdown could not prove that every writer stopped; "
                        "the application writer guard remains held until process exit"
                    )


app = FastAPI(title="Nmap Terrain Analyzer", version=APP_VERSION, lifespan=lifespan)
app.include_router(poc_router)
app.include_router(device_config_router)
app.include_router(device_analysis_router)
from app.access_routes import router as access_router
app.include_router(access_router)


@app.exception_handler(sqlite3.OperationalError)
async def database_error_response(request: Request, exc: sqlite3.OperationalError):
    if "locked" not in str(exc).lower() and "busy" not in str(exc).lower():
        raise exc
    return JSONResponse(
        {"detail": "The database is busy with another operation. Please retry shortly."},
        status_code=503, headers={"Retry-After": "2"},
    )


@app.exception_handler(EvidenceMaintenanceBlocked)
async def evidence_maintenance_response(request: Request, exc: EvidenceMaintenanceBlocked):
    return JSONResponse({"detail": str(exc)}, status_code=409)


def _retirement_projection_hold(request: Request) -> JSONResponse | HTMLResponse | None:
    """Keep required-mode evidence reads closed after protected-state failure."""
    path = request.url.path
    traffic_page = path == "/network-map/traffic"
    recovery_paths = {
        "/api/auth/login",
        "/api/auth/logout",
        "/api/auth/me",
        "/api/updates/launch",
        "/api/system/runtime-health",
    }
    if (not path.startswith("/api/") and not traffic_page) or path in recovery_paths:
        return None
    try:
        config = retirement_runtime_config()
    except RetirementRuntimeError as exc:
        status = None
        reason = str(exc)
    else:
        if config.mode != "required":
            return None
        try:
            # Startup admission alone is not enough: a host restore, protected
            # receipt failure, or out-of-band database replacement can happen
            # while this process is still alive. Revalidate the independent
            # authority before every ordinary evidence API request.
            status = validate_retirement_projection_runtime(DB_PATH, DATA_DIR)
        except (
            RetirementRuntimeError, EvidenceRetirementError, sqlite3.Error,
            OSError, ValueError,
        ) as exc:
            status = None
            reason = str(exc)
        else:
            reason = status.reason
            if status.ready:
                return None
    if traffic_page:
        return connection_traffic_page(None, status_code=503)
    return JSONResponse(
        {
            "detail": (
                "Evidence views are paused because protected retirement state could "
                f"not be verified: {reason}"
            )
        },
        status_code=503,
    )


@app.middleware("http")
async def local_authentication_guard(request: Request, call_next):
    request.state.analyst = None
    if request.method not in {"GET", "HEAD", "OPTIONS"}:
        origin = request.headers.get("origin")
        if origin and origin.rstrip("/").split("://", 1)[-1] != request.headers.get("host"):
            return JSONResponse({"detail": "Cross-origin changes are not allowed"}, status_code=403)
    if request.scope["path"].startswith("/api/access/") or request.scope["path"] == "/access":
        if not auth_enabled() or request.url.scheme != "https":
            return JSONResponse({"detail": "Sign in over HTTPS."}, status_code=403)
    if not auth_enabled():
        held = _retirement_projection_hold(request)
        if held is not None:
            return held
        return await call_next(request)
    public_paths = {
        "/health",
        "/health/startup",
        "/health/readiness",
        "/health/liveness",
        "/login",
        "/api/auth/login",
    }
    if request.scope["path"] in public_paths:
        return await call_next(request)
    analyst = session_identity(DB_PATH, request.cookies.get(SESSION_COOKIE))
    if analyst is None:
        if not request.url.path.startswith("/api/"):
            destination = request.url.path
            if request.url.query:
                destination += f"?{request.url.query}"
            return RedirectResponse(f"/login?next={destination}", status_code=303)
        return JSONResponse({"detail": "Authentication required"}, status_code=401)
    request.state.analyst = analyst
    # An individual never inherits the legacy combined-data API, including
    # future routes, report downloads, documentation and background polling.
    if analyst["role"] == "individual":
        path = request.scope["path"]
        if path == "/":
            return RedirectResponse("/access", status_code=303)
        if path not in {"/access", "/api/auth/logout", "/help/how-nct-works", "/assets/nct-session.js", "/api/auth/me"} and not path.startswith("/api/access/"):
            return JSONResponse({"detail": "Outside your assigned access."}, status_code=403)
    held = _retirement_projection_hold(request)
    if held is not None:
        return held
    if request.method not in {"GET", "HEAD", "OPTIONS"}:
        personal_default_change = (
            request.url.path == "/api/workspaces/layouts/default/clear"
            or request.url.path.endswith("/default")
            and request.url.path.startswith("/api/workspaces/layouts/")
        )
        if (
            analyst["role"] == "viewer"
            and request.url.path != "/api/auth/logout"
            and request.url.path != "/api/updates/launch"
            and not personal_default_change
        ):
            return JSONResponse({"detail": "Viewer accounts cannot make changes"}, status_code=403)
    response = await call_next(request)
    if analyst["role"] == "individual" or request.scope["path"].startswith("/api/access/"):
        response.headers["Cache-Control"] = "no-store"
    return response


def require_storage_admin(request: Request) -> None:
    if auth_enabled():
        require_admin(request)


def require_saved_analysis_operator(request: Request) -> str:
    analyst = request.state.analyst
    if auth_enabled():
        if analyst is None or analyst.get("role") not in {"analyst", "admin"}:
            raise HTTPException(status_code=403, detail="Analyst or administrator role required")
        return analyst["username"]
    return "local-operator"


def require_retirement_operator(request: Request) -> str:
    """Retirement always needs an attributable signed-in analyst or administrator."""
    if not auth_enabled():
        raise HTTPException(
            status_code=403,
            detail="Evidence retirement requires signed-in local authentication",
        )
    return require_saved_analysis_operator(request)


@app.get("/settings/system-health", response_class=HTMLResponse)
def system_health_page(request: Request) -> HTMLResponse:
    require_storage_admin(request)
    return storage_page()


@app.get("/hunting/offline-references", response_class=HTMLResponse)
def offline_exploit_references_page(request: Request) -> HTMLResponse:
    require_storage_admin(request)
    return exploit_references_page()


@app.get("/settings/updates", response_class=HTMLResponse)
def updates_workspace(request: Request):
    from app.update_ui import updates_page
    return updates_page(admin=(request.state.analyst or {}).get("role") == "admin"
                        and request.url.scheme == "https")


@app.get("/evidence-library", response_class=HTMLResponse)
def evidence_library_workspace():
    from app.evidence_library_ui import evidence_library_page
    return evidence_library_page()


@app.get("/api/evidence-library")
def evidence_library_catalog(
    request: Request,
    q: str = Query(default="", max_length=200), kind: str = "",
    file_format: str = Query(default="", max_length=20),
    scope: str = Query(default="", max_length=100),
    analyst: str = Query(default="", max_length=100), start: str = "", end: str = "",
    limit: int = Query(default=25, ge=1, le=100),
    after: str = Query(default="", max_length=1500),
):
    from app.evidence_library import list_evidence
    from app.evidence_retirement import EvidenceRetirementError
    try:
        result = list_evidence(
            DB_PATH,
            CONFIG_DIR,
            hostname_root=HOSTNAME_EVIDENCE_DIR,
            q=q,
            kind=kind,
            file_format=file_format,
            scope=scope,
            analyst=analyst,
            start=start,
            end=end,
            limit=limit,
            after=after,
        )
        signed_in = request.state.analyst
        guard_ready = (
            retirement_controls_available()
            and
            retirement_runtime_config().mode == "required"
            and retirement_runtime_status().ready
        )
        result["can_assign"] = not auth_enabled() or bool(
            signed_in and signed_in.get("role") in {"analyst", "admin"}
        )
        result["can_retire"] = bool(
            guard_ready
            and auth_enabled()
            and signed_in
            and signed_in.get("role") in {"analyst", "admin"}
        )
        return result
    except EvidenceRetirementError:
        raise HTTPException(status_code=503, detail="Evidence catalog retirement authority is unavailable. Review System Health and retry; no evidence was changed.") from None
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    except (sqlite3.Error, OSError):
        raise HTTPException(status_code=503, detail="Evidence catalog unavailable. Review System Health and retry; no evidence was changed.") from None


def _retirement_adapter(source_family: str):
    return adapter_for_source(
        source_family,
        hostname_evidence_dir=(
            HOSTNAME_EVIDENCE_DIR
            if source_family == HOSTNAME_EVIDENCE_UPLOAD
            else None
        ),
    )


@app.post("/api/evidence-retirements/preview")
def review_evidence_retirement(
    payload: EvidenceRetirementReviewRequest, request: Request,
) -> dict:
    actor = require_retirement_operator(request)
    try:
        require_retirement_controls_ready()
        review = preview_evidence_retirement(
            DB_PATH,
            source_family=payload.source_family,
            encounter_id=payload.encounter_id,
            adapter=_retirement_adapter(payload.source_family),
            actor=actor,
        )
        return {**review, "review_token": issue_review_token(review, actor=actor)}
    except EvidenceAlreadyRetired as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except EvidenceRetirementBlocked as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except EvidenceRetirementError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except RetirementRuntimeError as exc:
        raise HTTPException(
            status_code=503,
            detail=f"Evidence retirement controls are unavailable: {exc}",
        ) from exc
    except (sqlite3.Error, OSError) as exc:
        raise HTTPException(
            status_code=503,
            detail="Retirement review is unavailable. No evidence was changed.",
        ) from exc


@app.post("/api/evidence-retirements")
def confirm_evidence_retirement(
    payload: EvidenceRetirementConfirmRequest, request: Request,
) -> dict:
    actor = require_retirement_operator(request)
    try:
        require_retirement_controls_ready()
        reviewed = verify_review_token(
            payload.review_token,
            actor=actor,
            source_family=payload.source_family,
            encounter_id=payload.encounter_id,
        )
        expected_confirmation = (
            f"RETIRE {payload.source_family} {payload.encounter_id} AT "
            f"{reviewed['authority_revision']} "
            f"{str(reviewed['identity_snapshot_sha256'])[:12]}"
        )
        if payload.confirmation != expected_confirmation:
            raise EvidenceRetirementError(
                "Confirmation did not match the exact encounter shown in the review"
            )
        with retirement_commit_window():
            precommit_guard = validate_retirement_projection_runtime(
                DB_PATH, DATA_DIR,
            )
            if not precommit_guard.ready:
                raise RetirementRuntimeError(precommit_guard.reason)
            event = retire_evidence(
                DB_PATH,
                source_family=payload.source_family,
                encounter_id=payload.encounter_id,
                actor=actor,
                reason=payload.reason,
                adapter=_retirement_adapter(payload.source_family),
                expected_authority_revision=int(reviewed["authority_revision"]),
                expected_identity_snapshot_sha256=str(
                    reviewed["identity_snapshot_sha256"]
                ),
                expected_impact_sha256=str(reviewed["impact_sha256"]),
            )
            guard_status = validate_retirement_runtime(DB_PATH, DATA_DIR)
        if not guard_status.ready:
            return JSONResponse(
                {
                    "status": "retired-held",
                    "committed": True,
                    "revision": event["revision"],
                    "source_family": payload.source_family,
                    "encounter_id": payload.encounter_id,
                    "retired_at": event["retired_at"],
                    "detail": (
                        "The retirement receipt committed, but its independent protected "
                        "copy could not be verified. Evidence views are paused for host "
                        "reconciliation; do not repeat this retirement."
                    ),
                    "hold_reason": guard_status.reason,
                },
                status_code=503,
            )
        return {
            "status": "retired",
            "revision": event["revision"],
            "source_family": payload.source_family,
            "encounter_id": payload.encounter_id,
            "retired_at": event["retired_at"],
            "guard_revision": guard_status.revision,
        }
    except EvidenceAlreadyRetired as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except EvidenceRetirementBlocked as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except EvidenceRetirementError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except RetirementRuntimeError as exc:
        raise HTTPException(
            status_code=503,
            detail=f"Evidence retirement controls are unavailable: {exc}",
        ) from exc
    except (sqlite3.Error, OSError) as exc:
        raise HTTPException(
            status_code=503,
            detail="Retirement could not be recorded. No source files were deleted.",
        ) from exc


@app.get("/api/evidence-retirements")
def evidence_retirement_audit(
    request: Request,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> dict:
    require_retirement_operator(request)
    try:
        require_retirement_controls_ready()
        return list_retirement_records(DB_PATH, limit=limit, offset=offset)
    except EvidenceRetirementError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except RetirementRuntimeError as exc:
        raise HTTPException(
            status_code=503,
            detail=f"Retirement audit is unavailable: {exc}",
        ) from exc
    except sqlite3.Error as exc:
        raise HTTPException(
            status_code=503, detail="Retirement audit is unavailable"
        ) from exc


@app.post("/api/updates/launch")
def launch_recovery_workspace(request: Request):
    from app.update_transport import local_request
    analyst = request.state.analyst
    if not auth_enabled() or analyst is None:
        raise HTTPException(status_code=403, detail="Sign in to NCT before opening recovery. Host access remains available through the recovery launcher.")
    socket_path = os.environ.get("NCT_UPDATE_LAUNCH_SOCKET", "/run/nct-update/launch.sock")
    try:
        return local_request(socket_path, "POST", "/launch", {"actor": analyst["username"]})
    except (OSError, ValueError) as exc:
        raise HTTPException(status_code=503, detail="The trusted update helper is unavailable. Install or start the host recovery service before opening this workspace.") from exc


@app.get("/help/arkime-setup", response_class=PlainTextResponse)
def arkime_setup_instructions() -> PlainTextResponse:
    guide = Path(__file__).resolve().parent.parent / "docs" / "ARKIME_CONNECTOR_RANGE_SETUP.md"
    try:
        return PlainTextResponse(guide.read_text(encoding="utf-8"))
    except OSError:
        return PlainTextResponse(
            "Ask your server administrator for docs/ARKIME_CONNECTOR_RANGE_SETUP.md "
            "in the installation package. Return to How NCT Works for the operator steps.",
            status_code=503,
        )


@app.get("/help/how-nct-works", response_class=HTMLResponse)
def how_nct_works_readme(request: Request) -> HTMLResponse:
    return how_nct_works_page(
        assigned=(request.state.analyst or {}).get("role") == "individual",
        app_version=APP_VERSION, build_id=BUILD_ID, build_commit=BUILD_COMMIT,
    )


@app.get("/api/system/storage/arkime-retention")
def arkime_retention_preview(
    request: Request, days: int = Query(ge=1, le=36500),
    page: int = Query(default=1, ge=1), revision: str | None = Query(default=None, max_length=64),
):
    if not auth_enabled():
        raise HTTPException(status_code=403, detail="Sign in as an administrator to preview retention.")
    administrator = require_admin(request)
    try:
        result = preview_arkime_retention(DB_PATH, days, page=page, revision=revision)
        if not auth_enabled() or session_identity(DB_PATH, request.cookies.get(SESSION_COOKIE)) != administrator:
            raise HTTPException(status_code=403, detail="Administrator access changed. Sign in again.")
    except PreviewChanged as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except (EvidenceRetirementError, sqlite3.Error, OSError) as exc:
        raise HTTPException(status_code=503, detail="Cannot verify receipt history. Retry the preview.") from exc
    return JSONResponse(result, headers={"Cache-Control": "no-store"})


@app.get("/api/system/storage")
def system_storage_status(request: Request) -> dict:
    require_storage_admin(request)
    return storage_status(DB_PATH)


@app.get("/api/system/runtime-health")
def system_runtime_health(request: Request) -> dict:
    require_storage_admin(request)
    result = runtime_health_snapshot(DB_PATH, DATA_DIR)
    result["trends"] = runtime_trends_snapshot()
    result["deployment"] = deployment_profile_status()
    result["active_collection"] = active_collection_status()
    return result


@app.get("/api/system/scan-work-recovery")
def scan_work_recovery_status(request: Request) -> dict:
    # The scan queue is visible to every signed-in operator, so its read-only
    # consistency check follows the same boundary. The middleware has already
    # authenticated the request when authentication is enabled. Applying a
    # recovery still happens on the stopped host and resuming contact remains
    # administrator-only below.
    return {
        "pause": recovery_pause(DATA_DIR),
        "plan": diagnose_scan_work(DB_PATH),
        "live_scan_run_ids": active_scan_worker_ids(),
        "cancel_file_review": cancellation_review_required(),
        "resume_confirmation": "RESUME PRESERVED SCANS",
        "passive_resume_confirmation": "RESUME PASSIVE PULLS",
        "device_resume_confirmation": "RESUME DEVICE CONTACT",
        "local_resume_confirmation": "RESUME LOCAL PROCESSING",
        "storage_resume_confirmation": "RESUME STORAGE MAINTENANCE",
        "host_command": "sh scripts/nct-reset-unfinished.sh --container nct",
    }


@app.post("/api/system/scan-work-recovery/emergency-stop-clear")
def emergency_stop_clear_scan_work(
    request: Request, body: EmergencyStopClearRequest
) -> dict:
    if auth_enabled():
        verified = verify_credentials(DB_PATH, body.username, body.password)
        if not verified or verified.get("role") != "admin":
            raise HTTPException(status_code=401, detail="Administrator sign-in was not verified")
        actor = str(verified["username"])
    else:
        actor = "local-operator"
    try:
        result = emergency_stop_and_clear_scan_queue(
            actor=actor, db_path=DB_PATH, data_dir=DATA_DIR
        )
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {**result, "cleared_by": actor}


@app.post("/api/system/scan-work-recovery/resume")
def resume_recovered_scan_work(
    request: Request, body: ScanRecoveryResumeRequest
) -> dict:
    actor = require_admin(request) if auth_enabled() else {"username": "local-operator"}
    if body.confirmation.strip() != "RESUME PRESERVED SCANS":
        raise HTTPException(status_code=422, detail="Type RESUME PRESERVED SCANS exactly")
    if cancellation_review_required():
        raise HTTPException(status_code=409, detail="A saved status file still needs review")
    plan = diagnose_scan_work(DB_PATH)
    if plan.get("blockers"):
        raise HTTPException(
            status_code=409,
            detail="Recovery remains blocked: " + "; ".join(plan["blockers"]),
        )
    saved_pause = recovery_pause(DATA_DIR)
    try:
        cleared = clear_recovery_pause(DATA_DIR, body.plan_digest)
    except ScanWorkRecoveryError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if not cleared:
        raise HTTPException(status_code=409, detail="No reviewed scan recovery is paused")
    try:
        dispatched = dispatch_next_queued_run(db_path=DB_PATH, data_dir=DATA_DIR)
    except Exception as exc:
        restored = dict(saved_pause or {})
        restored.pop("path", None)
        restored.update({
            "state": "review_required",
            "plan_digest": body.plan_digest,
            "scan_contact_paused": True,
            "reason": "Recovered scans remain paused because dispatch could not start safely",
        })
        write_recovery_pause(DATA_DIR, restored)
        raise HTTPException(
            status_code=503,
            detail="Recovered scans remain paused because dispatch could not start safely",
        ) from exc
    return {
        "resumed": True,
        "resumed_by": actor["username"],
        "dispatched_run_id": (dispatched or {}).get("run_id"),
        "remaining_review_items": plan.get("affected_count", 0),
        "passive_contact_paused": passive_contact_paused(DATA_DIR),
    }


@app.post("/api/system/scan-work-recovery/resume-passive")
def resume_recovered_passive_work(
    request: Request, body: PassiveRecoveryResumeRequest
) -> dict:
    actor = require_admin(request) if auth_enabled() else {"username": "local-operator"}
    if body.confirmation.strip() != "RESUME PASSIVE PULLS":
        raise HTTPException(status_code=422, detail="Type RESUME PASSIVE PULLS exactly")
    plan = diagnose_scan_work(DB_PATH)
    if plan.get("blockers"):
        raise HTTPException(
            status_code=409,
            detail="Recovery remains blocked: " + "; ".join(plan["blockers"]),
        )
    saved_pause = recovery_pause(DATA_DIR)
    try:
        cleared = clear_passive_recovery_pause(DATA_DIR, body.plan_digest)
    except ScanWorkRecoveryError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if not cleared:
        raise HTTPException(status_code=409, detail="No reviewed passive recovery is paused")
    try:
        recover_interrupted_pulls(DB_PATH)
        start_arkime_pull_worker(DB_PATH)
    except Exception as exc:
        # If the worker cannot be made ready, restore the durable contact pause.
        # The operator can retry without a partly-authorized passive path.
        restored = dict(saved_pause or {})
        restored.pop("path", None)
        restored.update({
            "state": "review_required",
            "plan_digest": body.plan_digest,
            "passive_contact_paused": True,
            "reason": "Passive pulls remain paused because the worker could not start",
        })
        write_recovery_pause(DATA_DIR, restored)
        raise HTTPException(
            status_code=503,
            detail="Passive pulls remain paused because the worker could not start",
        ) from exc
    return {
        "resumed": True,
        "resumed_by": actor["username"],
        "scan_contact_paused": scan_contact_paused(DATA_DIR),
    }


@app.post("/api/system/scan-work-recovery/resume-device")
def resume_recovered_device_contact(
    request: Request, body: RecoveryGateResumeRequest
) -> dict:
    actor = require_admin(request) if auth_enabled() else {"username": "local-operator"}
    if body.confirmation.strip() != "RESUME DEVICE CONTACT":
        raise HTTPException(status_code=422, detail="Type RESUME DEVICE CONTACT exactly")
    plan = diagnose_scan_work(DB_PATH)
    if plan.get("blockers"):
        raise HTTPException(status_code=409, detail="Recovery remains blocked: " + "; ".join(plan["blockers"]))
    review = [item for item in plan.get("device_contacts", []) if item.get("action") == "preserve_review"]
    if review:
        raise HTTPException(
            status_code=409,
            detail="Close each interrupted device-contact review before enabling new device contact",
        )
    try:
        cleared = clear_recovery_gate(DATA_DIR, body.plan_digest, "device_contact_paused")
    except ScanWorkRecoveryError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if not cleared:
        raise HTTPException(status_code=409, detail="No reviewed device-contact recovery is paused")
    return {"resumed": True, "resumed_by": actor["username"]}


@app.post("/api/system/scan-work-recovery/resume-local")
def resume_recovered_local_processing(
    request: Request, body: RecoveryGateResumeRequest
) -> dict:
    actor = require_admin(request) if auth_enabled() else {"username": "local-operator"}
    if body.confirmation.strip() != "RESUME LOCAL PROCESSING":
        raise HTTPException(status_code=422, detail="Type RESUME LOCAL PROCESSING exactly")
    plan = diagnose_scan_work(DB_PATH)
    if plan.get("blockers"):
        raise HTTPException(status_code=409, detail="Recovery remains blocked: " + "; ".join(plan["blockers"]))
    saved_pause = recovery_pause(DATA_DIR)
    try:
        cleared = clear_recovery_gate(DATA_DIR, body.plan_digest, "local_processing_paused")
        if not cleared:
            raise ScanWorkRecoveryError("No reviewed local-processing recovery is paused")
        recover_missing_automated_nmap_intents(DB_PATH)
        resume_derived_job_worker()
        recover_interrupted_derived_jobs(DB_PATH)
        start_derived_job_worker(DB_PATH, DATA_DIR)
    except Exception as exc:
        restored = dict(saved_pause or {})
        restored.pop("path", None)
        restored["local_processing_paused"] = True
        restored["reason"] = "Local processing remains paused because its worker could not start safely"
        write_recovery_pause(DATA_DIR, restored)
        raise HTTPException(status_code=503, detail=restored["reason"]) from exc
    return {"resumed": True, "resumed_by": actor["username"]}


@app.post("/api/system/scan-work-recovery/resume-storage")
def resume_recovered_storage_maintenance(
    request: Request, body: RecoveryGateResumeRequest
) -> dict:
    actor = require_admin(request) if auth_enabled() else {"username": "local-operator"}
    if body.confirmation.strip() != "RESUME STORAGE MAINTENANCE":
        raise HTTPException(status_code=422, detail="Type RESUME STORAGE MAINTENANCE exactly")
    try:
        reviewed_pause = validate_recovery_gate(
            DATA_DIR, body.plan_digest, "storage_maintenance_paused",
        )
    except ScanWorkRecoveryError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if reviewed_pause is None:
        raise HTTPException(status_code=409, detail="No reviewed storage recovery is paused")
    plan = diagnose_scan_work(DB_PATH)
    if plan.get("blockers"):
        raise HTTPException(status_code=409, detail="Recovery remains blocked: " + "; ".join(plan["blockers"]))
    held = [item for item in plan.get("storage_maintenance", []) if item.get("action") == "preserve_safety_stop"]
    if evidence_recovery_required(DB_PATH):
        raise HTTPException(
            status_code=409,
            detail="Interrupted exact-content compaction still requires its dedicated recovery review",
        )
    if held:
        report = analyze_storage(DB_PATH)
        if report.get("issue_count") or report.get("active_collections_skipped"):
            raise HTTPException(
                status_code=409,
                detail=(
                    "Storage remains paused because a fresh retained-evidence verification "
                    "found issues or unfinished collections"
                ),
            )
        lease = work_lease_status(DB_PATH, "storage-maintenance")
        expected_lease = held[0]["lease_record"]
        if (
            not lease or lease.get("state") != "recovery_required"
            or int(lease.get("fencing_epoch") or -1) != int(expected_lease["fencing_epoch"])
            or lease.get("work_kind") != expected_lease["work_kind"]
            or lease.get("work_id") != expected_lease["work_id"]
        ):
            raise HTTPException(status_code=409, detail="The storage safety-stop state changed")
        if not clear_work_recovery(
            DB_PATH,
            "storage-maintenance",
            detail=f"{actor['username']}: fresh retained-evidence verification passed",
            expected_fencing_epoch=int(expected_lease["fencing_epoch"]),
            expected_work_kind=str(expected_lease["work_kind"]),
            expected_work_id=str(expected_lease["work_id"]),
        ):
            raise HTTPException(status_code=409, detail="The storage safety-stop state changed")
    try:
        cleared = clear_recovery_gate(DATA_DIR, body.plan_digest, "storage_maintenance_paused")
    except ScanWorkRecoveryError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if not cleared:
        raise HTTPException(status_code=409, detail="No reviewed storage recovery is paused")
    resume_storage_jobs()
    return {"resumed": True, "resumed_by": actor["username"]}


@app.get("/api/system/storage-architecture")
def system_storage_architecture(request: Request) -> dict:
    require_storage_admin(request)
    return shared_storage_status()


@app.get("/api/system/analysis-status")
def system_analysis_status(
    request: Request,
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> dict:
    require_storage_admin(request)
    return list_derived_result_status(DB_PATH, limit=limit, offset=offset)


@app.get("/api/system/analysis-versions")
def system_analysis_versions(
    request: Request,
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> dict:
    require_storage_admin(request)
    return list_version_groups(DB_PATH, limit=limit, offset=offset)


@app.get("/api/system/analysis-jobs")
def system_analysis_jobs(
    request: Request,
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> dict:
    require_storage_admin(request)
    return list_derived_jobs(DB_PATH, limit=limit, offset=offset)


@app.get("/api/system/ingestion-status")
def system_ingestion_status(
    request: Request,
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> dict:
    require_storage_admin(request)
    return list_ingestion_status(DB_PATH, limit=limit, offset=offset)


@app.post("/api/scan-runs/{run_id}/analysis-jobs", status_code=202)
def prepare_scan_analysis_job(
    run_id: str, payload: SavedAnalysisJobRequest, request: Request,
) -> dict:
    actor = require_saved_analysis_operator(request)
    try:
        return enqueue_nmap_base_job(
            DB_PATH, run_id, request_token=payload.request_token, requested_by=actor,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc.args[0])) from exc
    except (DerivedJobConflict, ValueError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.post("/api/system/analysis-jobs/{job_id}/retry", status_code=202)
def retry_saved_analysis_job(
    job_id: str, payload: SavedAnalysisJobRequest, request: Request,
) -> dict:
    actor = require_saved_analysis_operator(request)
    try:
        return retry_derived_job(
            DB_PATH, job_id, request_token=payload.request_token, requested_by=actor,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc.args[0])) from exc
    except (DerivedJobConflict, ValueError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.get("/api/system/analysis-versions/{group_id}/results")
def system_analysis_version_results(
    group_id: str,
    request: Request,
    representative_result_id: str = Query(min_length=1, max_length=256),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> dict:
    require_storage_admin(request)
    try:
        return list_version_group_results(
            DB_PATH,
            group_id,
            representative_result_id,
            limit=limit,
            offset=offset,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc.args[0])) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def _dependency_response(operation):
    try:
        return operation()
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc.args[0])) from exc
    except (DerivedDependencyIntegrityError, UnsupportedDerivedDependency) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.get("/api/system/analysis-status/{result_id}/inputs")
def system_analysis_inputs(
    result_id: str,
    request: Request,
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> dict:
    require_storage_admin(request)
    return _dependency_response(
        lambda: list_result_inputs(DB_PATH, result_id, limit=limit, offset=offset)
    )


@app.get("/api/system/analysis-status/{result_id}/inputs/{role}/source-records")
def system_analysis_input_sources(
    result_id: str,
    role: str,
    request: Request,
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> dict:
    require_storage_admin(request)
    return _dependency_response(
        lambda: list_input_observations(
            DB_PATH, result_id, role, limit=limit, offset=offset,
        )
    )


@app.get("/api/system/analysis-status/{result_id}/inputs/{role}/saved-calculations")
def system_analysis_input_dependents(
    result_id: str,
    role: str,
    request: Request,
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> dict:
    require_storage_admin(request)
    return _dependency_response(
        lambda: list_input_dependents(
            DB_PATH, result_id, role, limit=limit, offset=offset,
        )
    )


@app.post("/api/system/storage/compact", status_code=202)
def system_storage_compact(body: StorageCompactionRequest, request: Request) -> dict:
    require_storage_admin(request)
    try:
        return start_storage_job(
            DB_PATH, "compact", plan_id=body.plan_id, confirmation=body.confirmation,
        )
    except (ValueError, EvidenceMaintenanceBlocked) as exc:
        raise HTTPException(
            status_code=409 if "running" in str(exc).lower() or isinstance(exc, EvidenceMaintenanceBlocked) else 400,
            detail=str(exc),
        ) from exc


@app.post("/api/system/storage/{mode}", status_code=202)
def system_storage_start(mode: str, request: Request) -> dict:
    require_storage_admin(request)
    try:
        return start_storage_job(DB_PATH, mode)
    except ValueError as exc:
        raise HTTPException(status_code=409 if "already running" in str(exc) else 400, detail=str(exc)) from exc


def require_network_scope_admin(request: Request) -> str:
    if request.method not in {"GET", "HEAD", "OPTIONS"}:
        origin = request.headers.get("origin")
        if origin and origin.rstrip("/").split("://", 1)[-1] != request.headers.get("host"):
            raise HTTPException(status_code=403, detail="Cross-origin changes are not allowed")
    if auth_enabled():
        return require_admin(request)["username"]
    return signed_in_username(request) or "local-operator"


def _network_scope_error(exc: Exception) -> HTTPException:
    if isinstance(exc, KeyError):
        return HTTPException(status_code=404, detail=str(exc.args[0]))
    if isinstance(exc, NetworkScopeConflict):
        return HTTPException(status_code=409, detail=str(exc))
    message = str(exc)
    status = 409 if "already" in message.lower() or "archived" in message.lower() else 422
    return HTTPException(status_code=status, detail=message)


@app.get("/settings/network-scopes")
def network_scopes_page(request: Request) -> RedirectResponse:
    require_network_scope_admin(request)
    return RedirectResponse(
        url="/settings/mission-environment#missionScopePanel", status_code=307
    )


@app.get("/settings/scope-safety", response_class=HTMLResponse)
def collection_safety_page() -> RedirectResponse:
    return RedirectResponse(
        url="/settings/mission-environment#noStrikePanel", status_code=307
    )


@app.get("/api/collection-safety-setup")
def collection_safety_status(request: Request) -> dict:
    init_poc_storage(DB_PATH)
    return get_collection_safety_status(DB_PATH)


@app.post("/api/collection-safety-setup/reviews", status_code=201)
def collection_safety_review(
    request: Request, payload: CollectionSafetyReviewRequest
) -> dict:
    actor = require_network_scope_admin(request)
    try:
        init_poc_storage(DB_PATH)
        return record_collection_safety_review(
            DB_PATH,
            scope_id=payload.scope_id,
            expected_scope_version=payload.expected_scope_version,
            expected_no_strike_revision=payload.expected_no_strike_revision,
            empty_no_strike_reviewed=payload.empty_no_strike_reviewed,
            reviewed_by=actor,
            reason=payload.reason,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc.args[0])) from exc
    except CollectionSafetySetupIncomplete as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.get("/api/network-scopes")
def network_scopes_list(request: Request, include_archived: bool = False) -> list[dict]:
    require_network_scope_admin(request)
    return list_network_scopes(DB_PATH, include_archived=include_archived)


@app.post("/api/network-scopes", status_code=201)
def network_scope_create(request: Request, payload: NetworkScopeCreateRequest) -> dict:
    actor = require_network_scope_admin(request)
    try:
        return create_network_scope(DB_PATH, label=payload.label,
                                    description=payload.description,
                                    created_by=actor, reason=payload.reason)
    except ValueError as exc:
        raise _network_scope_error(exc) from exc


@app.patch("/api/network-scopes/{scope_id}")
def network_scope_update(scope_id: str, request: Request,
                         payload: NetworkScopeUpdateRequest) -> dict:
    actor = require_network_scope_admin(request)
    try:
        return update_network_scope(
            DB_PATH, scope_id, expected_version=payload.expected_version,
            updated_by=actor, reason=payload.reason, label=payload.label,
            description=payload.description,
        )
    except (KeyError, ValueError) as exc:
        raise _network_scope_error(exc) from exc


@app.post("/api/network-scopes/{scope_id}/archive")
def network_scope_archive(scope_id: str, request: Request,
                          payload: NetworkScopeArchiveRequest) -> dict:
    actor = require_network_scope_admin(request)
    try:
        return archive_network_scope(
            DB_PATH, scope_id, expected_version=payload.expected_version,
            archived_by=actor, reason=payload.reason,
        )
    except (KeyError, ValueError) as exc:
        raise _network_scope_error(exc) from exc


@app.get("/api/network-scopes/{scope_id}/history")
def network_scope_history(scope_id: str, request: Request) -> list[dict]:
    require_network_scope_admin(request)
    if not any(item["scope_id"] == scope_id
               for item in list_network_scopes(DB_PATH, include_archived=True)):
        raise HTTPException(status_code=404, detail="Network scope not found")
    return list_network_scope_history(DB_PATH, scope_id)


def require_mission_environment_admin(request: Request) -> str:
    if auth_enabled():
        return require_admin(request)["username"]
    return signed_in_username(request) or "local-operator"


def _mission_environment_error(exc: Exception) -> HTTPException:
    if isinstance(exc, KeyError):
        return HTTPException(status_code=404, detail=str(exc.args[0]))
    if isinstance(exc, MissionEnvironmentConflict):
        return HTTPException(status_code=409, detail=str(exc))
    message = str(exc)
    status = 409 if "archived" in message.lower() else 422
    return HTTPException(status_code=status, detail=message)


@app.get("/settings/mission-environment", response_class=HTMLResponse)
def mission_environment_settings() -> HTMLResponse:
    return mission_environment_page()


@app.get("/api/mission-environment")
def mission_environment_status(
    request: Request,
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    include_archived: bool = False,
) -> dict:
    result = get_mission_environment(
        DB_PATH, limit=limit, offset=offset, include_archived=include_archived,
    )
    result["tools"] = apply_bundled_tool_inventory(result["tools"])
    analyst = request.state.analyst
    result["can_edit"] = not auth_enabled() or bool(
        analyst and analyst.get("role") == "admin"
    )
    result["declaration_only"] = False
    result["collection_gate"] = "exact_saved_network_review"
    return result


def _limit_response(request, action):
    actor = require_mission_environment_admin(request)
    try:
        data = action(actor)
    except ChangedReview as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail="Administrator role required") from exc
    except sqlite3.Error as exc:
        raise HTTPException(status_code=503, detail="Cannot verify saved work. Retry the comparison.") from exc
    return JSONResponse(data, headers={"Cache-Control": "no-store"})


@app.post("/api/mission-environment/scan-limit-preview")
def preview_scan_limits(request: Request, proposal: ScanLimitProposal):
    return _limit_response(request, lambda actor: preview_limits(DB_PATH, proposal, actor))


@app.get("/api/mission-environment/scan-limit-review")
def read_scan_limit_review(request: Request):
    return _limit_response(request, lambda _: {"review": latest_limit_review(DB_PATH)})


@app.post("/api/mission-environment/scan-limit-review")
def record_scan_limit_review(request: Request, change: SaveLimitReview):
    return _limit_response(request, lambda actor: save_limit_review(
        DB_PATH, change, actor, authenticated=auth_enabled(),
    ))


@app.get("/api/mission-environment/scan-limit-decision")
def read_scan_limit_decision(request: Request):
    if not auth_enabled():
        raise HTTPException(status_code=403, detail="Sign in as an administrator to manage scan limits.")
    return _limit_response(request, lambda actor: scan_limit_decisions(
        DB_PATH, actor, session=request.cookies.get(SESSION_COOKIE),
    ))


@app.post("/api/mission-environment/scan-limit-decision")
def decide_scan_limits(request: Request, change: ScanLimitDecision):
    if not auth_enabled():
        raise HTTPException(status_code=403, detail="Sign in as an administrator to manage scan limits.")
    return _limit_response(request, lambda actor: scan_limit_decisions(
        DB_PATH, actor, change, session=request.cookies.get(SESSION_COOKIE),
    ))


@app.patch("/api/mission-environment/tools/{tool_key}")
def mission_environment_tool_update(
    tool_key: str, payload: MissionToolUpdateRequest, request: Request,
) -> dict:
    actor = require_mission_environment_admin(request)
    try:
        return update_mission_tool(
            DB_PATH, tool_key, expected_version=payload.expected_version,
            availability=payload.availability, version_text=payload.version_text,
            access_method=payload.access_method, notes=payload.notes,
            actor=actor, reason=payload.reason,
        )
    except (KeyError, ValueError) as exc:
        raise _mission_environment_error(exc) from exc


@app.patch("/api/mission-environment/scopes/{scope_id}")
def mission_environment_scope_update(
    scope_id: str, payload: MissionScopeUpdateRequest, request: Request,
) -> dict:
    actor = require_mission_environment_admin(request)
    try:
        return update_scope_context(
            DB_PATH, scope_id, expected_version=payload.expected_version,
            nmap_coverage=payload.nmap_coverage,
            arkime_coverage=payload.arkime_coverage,
            kibana_coverage=payload.kibana_coverage,
            config_coverage=payload.config_coverage,
            nmap_authorization=payload.nmap_authorization,
            device_evidence=payload.device_evidence,
            blind_spots=list(payload.blind_spots), notes=payload.notes,
            actor=actor, reason=payload.reason,
        )
    except (KeyError, ValueError) as exc:
        raise _mission_environment_error(exc) from exc


@app.post("/api/mission-environment/network-ownership")
def mission_ownership_save(payload: NetworkOwnershipRequest, request: Request) -> dict:
    actor = require_mission_environment_admin(request)
    try:
        return record_network_ownership(DB_PATH, actor=actor, **payload.model_dump())
    except (KeyError, ValueError, MissionEnvironmentConflict) as exc:
        raise _mission_environment_error(exc) from exc


@app.get("/api/mission-environment/network-ownership")
def mission_ownership_history(scope_id: str, network: str, offset: int = Query(default=0, ge=0)) -> list[dict]:
    try:
        return network_ownership_history(DB_PATH, scope_id, network, offset)
    except ValueError as exc:
        raise _mission_environment_error(exc) from exc


@app.post("/api/mission-environment/special-roles")
def mission_environment_special_roles_create(
    payload: SpecialDeviceRoleCreateRequest, request: Request,
) -> dict:
    actor = require_mission_environment_admin(request)
    try:
        records = create_special_device_roles(
            DB_PATH, scope_id=payload.scope_id, addresses=list(payload.addresses),
            role_key=payload.role_key.value, custom_role=payload.custom_role,
            device_label=payload.device_label, actor=actor, reason=payload.reason,
            declared_ports=list(payload.declared_ports),
            declared_port_names=payload.declared_port_names,
            declared_services=list(payload.declared_services),
        )
        return {"created": len(records), "records": records}
    except (KeyError, ValueError) as exc:
        raise _mission_environment_error(exc) from exc


@app.patch("/api/mission-environment/special-roles/{role_id}")
def mission_environment_special_role_update(
    role_id: str, payload: SpecialDeviceRoleUpdateRequest, request: Request,
) -> dict:
    actor = require_mission_environment_admin(request)
    try:
        return save_special_device_role(
            DB_PATH, role_id=role_id, expected_version=payload.expected_version,
            scope_id=payload.scope_id, address=payload.address,
            role_key=payload.role_key.value, custom_role=payload.custom_role,
            device_label=payload.device_label, actor=actor, reason=payload.reason,
            declared_ports=list(payload.declared_ports),
            declared_port_names=payload.declared_port_names,
            declared_services=list(payload.declared_services),
        )
    except (KeyError, ValueError) as exc:
        raise _mission_environment_error(exc) from exc


@app.delete("/api/mission-environment/special-roles/{role_id}")
def mission_environment_special_role_retire(
    role_id: str, payload: SpecialDeviceRoleRetireRequest, request: Request,
) -> dict:
    actor = require_mission_environment_admin(request)
    try:
        return retire_special_device_role(
            DB_PATH, role_id=role_id, expected_version=payload.expected_version,
            actor=actor, reason=payload.reason,
        )
    except (KeyError, ValueError) as exc:
        raise _mission_environment_error(exc) from exc


@app.get("/api/mission-environment/{kind}/{key}/history")
def mission_environment_history(
    kind: Literal["tool", "scope"], key: str,
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> dict:
    return list_mission_history(
        DB_PATH, kind=kind, key=key, limit=limit, offset=offset,
    )


def require_passive_importer(request: Request) -> str:
    if auth_enabled():
        analyst = request.state.analyst
        if analyst is None:
            raise HTTPException(status_code=401, detail="Authentication required")
        if analyst.get("role") not in {"analyst", "admin"}:
            raise HTTPException(status_code=403, detail="Analyst or administrator role required")
        return analyst["username"]
    return signed_in_username(request) or "local-operator"


def _arkime_error(exc: Exception) -> HTTPException:
    if isinstance(exc, RetiredEvidenceDependency):
        return HTTPException(status_code=404, detail="This Arkime evidence was retired from ordinary use.")
    if isinstance(exc, KeyError):
        return HTTPException(status_code=404, detail=str(exc.args[0]))
    if isinstance(exc, (
        ArkimeEvidenceConflict, ArkimeSummaryConflict, ArkimeCoverageConflict,
        ArkimeHistoryConflict,
    )):
        return HTTPException(status_code=409, detail=str(exc))
    return HTTPException(status_code=422, detail=str(exc))


@app.get("/arkime", response_class=HTMLResponse)
def arkime_workspace(request: Request) -> HTMLResponse:
    return viewing_page(arkime_page(), DB_PATH, request.state.analyst)


@app.get("/api/arkime/summary-template.csv")
def arkime_summary_template() -> Response:
    content = (
        "source_ip,destination_ip,destination_port,transport,detected_protocol,"
        "vlan,session_count,packet_count,byte_count\n"
        "192.0.2.10,198.51.100.20,443,tcp,tls,10,4,14,4096\n"
    )
    return Response(
        content=content,
        media_type="text/csv",
        headers={
            "Content-Disposition": 'attachment; filename="nct-arkime-summary-v1.csv"'
        },
    )


@app.get("/api/arkime/coverage-windows")
def arkime_coverage_window_history(
    scope_id: str | None = None,
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    revision: str | None = None,
    recommend_stream_identity: str | None = Query(default=None, max_length=64),
    overlap_minutes: int = Query(default=5, ge=0, le=1439),
    cutoff: str | None = Query(default=None, max_length=64),
    collection_delay_seconds: int = Query(default=60, ge=0, le=3600),
) -> dict:
    try:
        return list_arkime_coverage_windows(
            DB_PATH, scope_id=scope_id, limit=limit, offset=offset,
            revision=revision, recommend_stream_identity=recommend_stream_identity,
            overlap_minutes=overlap_minutes, cutoff=cutoff,
            collection_delay_seconds=collection_delay_seconds,
        )
    except ArkimeCoverageError as exc:
        raise _arkime_error(exc) from exc


@app.get("/api/arkime/unobserved-services")
def arkime_unobserved_services(import_id: str, limit: int = Query(default=25, ge=1, le=100), offset: int = Query(default=0, ge=0), candidate_revision: str | None = Query(default=None, pattern="^[0-9a-f]{64}$")) -> dict:
    try:
        return compare_unobserved_services(DB_PATH, import_id, limit=limit, offset=offset, candidate_revision=candidate_revision)
    except ArkimeComparisonChanged as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ArkimeAnalyticsError as exc:
        raise _arkime_error(exc) from exc


@app.get("/api/arkime/service-utilization")
def arkime_service_utilization(import_id: str, limit: int = Query(default=25, ge=1, le=100), offset: int = Query(default=0, ge=0), candidate_revision: str | None = Query(default=None, pattern="^[0-9a-f]{64}$")) -> dict:
    try:
        return compare_unobserved_services(DB_PATH, import_id, limit=limit, offset=offset, candidate_revision=candidate_revision, include_traffic=True)
    except ArkimeComparisonChanged as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ArkimeAnalyticsError as exc:
        raise _arkime_error(exc) from exc


@app.get("/api/arkime/traffic-analysis")
def arkime_retained_traffic_analysis(
    import_id: str,
    passive_scope: str | None = Query(default=None, min_length=1, max_length=100),
    passive_ip: str | None = Query(default=None, min_length=1, max_length=64),
    limit: int = Query(default=25, ge=1, le=100),
    path_limit: int = Query(default=25, ge=1, le=100),
    path_offset: int = Query(default=0, ge=0),
    filters: str | None = Query(default=None, max_length=8192),
    expression: str | None = Query(default=None, max_length=8192),
    match_mode: Literal["all", "any"] = "all",
) -> dict:
    try:
        if expression is not None and filters is not None:
            raise ArkimeAnalyticsError("Send either a typed expression or filter clauses, not both")
        decoded_filters = json.loads(filters) if filters else []
        if expression is not None:
            decoded_filters, match_mode = parse_arkime_filter_expression(expression)
        return analyze_arkime_import(
            DB_PATH, import_id, limit=limit, filters=decoded_filters,
            match_mode=match_mode, path_limit=path_limit, path_offset=path_offset,
            passive_scope=passive_scope, passive_ip=passive_ip,
        )
    except RetiredEvidenceDependency as exc:
        raise _arkime_error(exc) from exc
    except EvidenceRetirementError as exc:
        raise HTTPException(status_code=503, detail="Evidence retirement authority is unavailable") from exc
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=422, detail="filters must be valid JSON") from exc
    except (KeyError, ArkimeAnalyticsError) as exc:
        raise _arkime_error(exc) from exc


class ArkimeHistoryBuildPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")
    anchor_run_id: str = Field(min_length=1, max_length=200)


@app.get("/api/arkime/history-streams")
def arkime_history_stream_options(
    limit: int = Query(default=100, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> dict:
    try:
        return list_arkime_history_streams(DB_PATH, limit=limit, offset=offset)
    except ArkimeHistoryError as exc:
        raise _arkime_error(exc) from exc


@app.post("/api/arkime/history", status_code=201)
def arkime_history_build(request: Request, payload: ArkimeHistoryBuildPayload) -> dict:
    actor = require_passive_importer(request)
    try:
        return build_arkime_history(DB_PATH, payload.anchor_run_id, actor=actor)
    except (KeyError, ArkimeHistoryError) as exc:
        raise _arkime_error(exc) from exc


@app.get("/api/arkime/history")
def arkime_history_list(
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    stream_identity: str | None = Query(default=None, min_length=64, max_length=64),
) -> dict:
    try:
        return list_arkime_histories(
            DB_PATH, limit=limit, offset=offset, stream_identity=stream_identity,
        )
    except ArkimeHistoryError as exc:
        raise _arkime_error(exc) from exc


@app.get("/api/arkime/history/{result_id}")
def arkime_history_detail(
    result_id: str,
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    path_filter: str | None = Query(default=None, max_length=200),
) -> dict:
    try:
        return get_arkime_history(
            DB_PATH, result_id, limit=limit, offset=offset, path_filter=path_filter,
        )
    except (KeyError, ArkimeHistoryError) as exc:
        raise _arkime_error(exc) from exc


@app.get("/api/arkime/history/{result_id}/paths/{path_key}/evidence")
def arkime_history_path_evidence(
    result_id: str, path_key: str,
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> dict:
    try:
        return get_arkime_history_path_evidence(
            DB_PATH, result_id, path_key, limit=limit, offset=offset,
        )
    except (KeyError, ArkimeHistoryError) as exc:
        raise _arkime_error(exc) from exc


@app.get("/api/arkime/history/{result_id}/record-exclusions")
def arkime_history_record_exclusions(
    result_id: str,
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> dict:
    try:
        return get_arkime_history_record_exclusions(
            DB_PATH, result_id, limit=limit, offset=offset,
        )
    except (KeyError, ArkimeHistoryError) as exc:
        raise _arkime_error(exc) from exc


@app.post("/api/arkime/imports", status_code=201)
async def arkime_import(
    request: Request,
    file: Annotated[UploadFile, File()],
    scope_id: Annotated[str, Form()],
    operator_sensor: Annotated[str, Form()],
    query_start: Annotated[str, Form()],
    query_end: Annotated[str, Form()],
    bounding_mode: Annotated[str, Form()],
    operator_export_assessment: Annotated[str, Form()],
    capture_coverage: Annotated[str, Form()],
    query_expression: Annotated[str, Form()] = "",
) -> dict:
    actor = require_passive_importer(request)
    content = await file.read(MAX_ARKIME_JSON_BYTES + 1)
    if len(content) > MAX_ARKIME_JSON_BYTES:
        raise HTTPException(status_code=413, detail="The Arkime JSON file exceeds the 10 MiB intake limit")
    try:
        return import_arkime_sessions_json(
            DB_PATH, content=content,
            original_filename=file.filename or "arkime-sessions.json",
            media_type=file.content_type or "application/json",
            scope_id=scope_id, operator_sensor=operator_sensor,
            query_start=query_start, query_end=query_end,
            bounding_mode=bounding_mode,
            operator_export_assessment=operator_export_assessment,
            capture_coverage=capture_coverage,
            query_expression=query_expression, actor=actor,
        )
    except EvidenceMaintenanceBlocked as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except (KeyError, ArkimeEvidenceError) as exc:
        raise _arkime_error(exc) from exc


@app.get("/api/arkime/imports")
def arkime_import_history(
    scope_id: str | None = None,
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    revision: str | None = None,
) -> dict:
    try:
        return list_arkime_imports(
            DB_PATH, scope_id=scope_id, limit=limit, offset=offset, revision=revision,
        )
    except ArkimeEvidenceError as exc:
        raise _arkime_error(exc) from exc


@app.get("/api/arkime/imports/{import_id}")
def arkime_import_detail(
    import_id: str,
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    receipt: str | None = Query(default=None, max_length=200),
) -> dict:
    try:
        return get_arkime_import(DB_PATH, import_id, limit=limit, offset=offset, receipt_id=receipt)
    except (KeyError, ArkimeEvidenceError, RetiredEvidenceDependency) as exc:
        raise _arkime_error(exc) from exc


@app.get("/api/arkime/imports/{import_id}/sessions/{receipt_id}/dns")
def arkime_session_dns_status(request: Request, import_id: str, receipt_id: str) -> dict:
    from app.arkime_dns import session_dns_status

    try:
        result = session_dns_status(DB_PATH, HOSTNAME_EVIDENCE_DIR, DATA_DIR, import_id, receipt_id)
    except (KeyError, RetiredEvidenceDependency) as exc:
        raise _arkime_error(exc) from exc
    except ArkimeConnectorError as exc:
        raise _arkime_connector_error(exc) from exc
    except EvidenceRetirementError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    if result["state"] == "ready" and auth_enabled() and (request.state.analyst or {}).get("role") not in {"analyst", "admin"}:
        return {"state": "unavailable", "detail": "An analyst or administrator can pull DNS details."}
    return result


@app.post("/api/arkime/imports/{import_id}/sessions/{receipt_id}/dns")
def arkime_session_dns_pull(request: Request, import_id: str, receipt_id: str) -> dict:
    from app.arkime_dns import pull_session_dns

    actor = require_passive_importer(request)
    try:
        return pull_session_dns(DB_PATH, HOSTNAME_EVIDENCE_DIR, DATA_DIR, import_id, receipt_id, actor=actor)
    except (KeyError, RetiredEvidenceDependency) as exc:
        raise _arkime_error(exc) from exc
    except ArkimeConnectorError as exc:
        raise _arkime_connector_error(exc) from exc
    except EvidenceMaintenanceBlocked as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except EvidenceRetirementError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.get("/api/arkime/imports/{import_id}/raw")
def arkime_import_raw(import_id: str) -> Response:
    try:
        source, content = read_verified_arkime_source(DB_PATH, import_id)
    except (KeyError, ArkimeEvidenceError, RetiredEvidenceDependency) as exc:
        raise _arkime_error(exc) from exc
    filename = safe_name(source["original_filename"] or "arkime-sessions.json", "arkime-sessions.json")
    return Response(
        content=content,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.post("/api/arkime/summary-imports", status_code=201)
async def arkime_summary_import(
    request: Request,
    file: Annotated[UploadFile, File()],
    scope_id: Annotated[str, Form()],
    operator_sensor: Annotated[str, Form()],
    query_start: Annotated[str, Form()],
    query_end: Annotated[str, Form()],
    bounding_mode: Annotated[str, Form()],
    summary_basis: Annotated[str, Form()],
    operator_export_assessment: Annotated[str, Form()],
    capture_coverage: Annotated[str, Form()],
    top_n_limit: Annotated[int | None, Form()] = None,
    query_expression: Annotated[str, Form()] = "",
) -> dict:
    actor = require_passive_importer(request)
    content = await file.read(MAX_ARKIME_SUMMARY_BYTES + 1)
    if len(content) > MAX_ARKIME_SUMMARY_BYTES:
        raise HTTPException(
            status_code=413,
            detail="The Arkime summary CSV exceeds the 10 MiB intake limit",
        )
    try:
        return import_arkime_summary_csv(
            DB_PATH, content=content,
            original_filename=file.filename or "arkime-summary.csv",
            media_type=file.content_type or "text/csv",
            scope_id=scope_id, operator_sensor=operator_sensor,
            query_start=query_start, query_end=query_end,
            bounding_mode=bounding_mode, query_expression=query_expression,
            summary_basis=summary_basis, top_n_limit=top_n_limit,
            operator_export_assessment=operator_export_assessment,
            capture_coverage=capture_coverage, actor=actor,
        )
    except EvidenceMaintenanceBlocked as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except (KeyError, ArkimeSummaryError) as exc:
        raise _arkime_error(exc) from exc


@app.get("/api/arkime/summary-imports")
def arkime_summary_import_history(
    scope_id: str | None = None,
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    revision: str | None = None,
) -> dict:
    try:
        return list_arkime_summary_imports(
            DB_PATH, scope_id=scope_id, limit=limit, offset=offset,
            revision=revision,
        )
    except ArkimeSummaryError as exc:
        raise _arkime_error(exc) from exc


@app.get("/api/arkime/summary-imports/{import_id}")
def arkime_summary_import_detail(
    import_id: str,
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> dict:
    try:
        return get_arkime_summary_import(
            DB_PATH, import_id, limit=limit, offset=offset,
        )
    except (KeyError, ArkimeSummaryError, RetiredEvidenceDependency) as exc:
        raise _arkime_error(exc) from exc


@app.get("/api/arkime/summary-imports/{import_id}/raw")
def arkime_summary_import_raw(import_id: str) -> Response:
    try:
        source, content = read_verified_arkime_summary_source(DB_PATH, import_id)
    except (KeyError, ArkimeSummaryError, RetiredEvidenceDependency) as exc:
        raise _arkime_error(exc) from exc
    filename = safe_name(
        source["original_filename"] or "arkime-summary.csv",
        "arkime-summary.csv",
    )
    return Response(
        content=content,
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def _arkime_connector_error(exc: Exception) -> HTTPException:
    if isinstance(exc, KeyError):
        return HTTPException(status_code=404, detail=str(exc.args[0]))
    if isinstance(exc, ArkimeConnectorConflict):
        return HTTPException(status_code=409, detail=str(exc))
    return HTTPException(status_code=422, detail=str(exc))


@app.get("/api/arkime/connector")
def arkime_connector_configuration() -> dict:
    return connector_status()


@app.get("/api/arkime/pull-profiles")
def arkime_pull_profile_list(
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> dict:
    try:
        return list_pull_profiles(DB_PATH, limit=limit, offset=offset)
    except ArkimeConnectorError as exc:
        raise _arkime_connector_error(exc) from exc


@app.post("/api/arkime/pull-profiles", status_code=201)
def arkime_pull_profile_create(
    request: Request, payload: ArkimePullProfileRequest,
) -> dict:
    require_storage_admin(request)
    actor = signed_in_username(request) or "local-administrator"
    try:
        return create_pull_profile(DB_PATH, payload.model_dump(), actor=actor)
    except (KeyError, ArkimeConnectorError) as exc:
        raise _arkime_connector_error(exc) from exc


@app.post("/api/arkime/pull-profiles/{profile_id}/enabled")
def arkime_pull_profile_enabled(
    request: Request, profile_id: str, payload: ArkimePullEnabledRequest,
) -> dict:
    require_storage_admin(request)
    actor = signed_in_username(request) or "local-administrator"
    try:
        return set_pull_profile_enabled(
            DB_PATH, profile_id, enabled=payload.enabled, actor=actor,
        )
    except (KeyError, ArkimeConnectorError) as exc:
        raise _arkime_connector_error(exc) from exc


@app.get("/api/arkime/pull-runs")
def arkime_pull_run_list(
    profile_id: str | None = None,
    limit: int = Query(default=50, ge=1, le=100),
) -> dict:
    try:
        return list_pull_runs(DB_PATH, profile_id=profile_id, limit=limit)
    except ArkimeConnectorError as exc:
        raise _arkime_connector_error(exc) from exc


@app.post("/api/arkime/pull-profiles/{profile_id}/pull-now", status_code=202)
def arkime_pull_profile_now(request: Request, profile_id: str) -> dict:
    actor = require_passive_importer(request)
    try:
        return enqueue_pull_now(DB_PATH, profile_id, actor=actor)
    except (KeyError, ArkimeConnectorError) as exc:
        raise _arkime_connector_error(exc) from exc


@app.post("/api/arkime/pull-runs/{run_id}/retry", status_code=202)
def arkime_pull_run_retry(request: Request, run_id: str) -> dict:
    actor = require_passive_importer(request)
    try:
        return retry_pull_run(DB_PATH, run_id, actor=actor)
    except (KeyError, ArkimeConnectorError) as exc:
        raise _arkime_connector_error(exc) from exc


@app.post("/api/arkime/pull-runs/{run_id}/cancel", status_code=202)
def arkime_pull_run_cancel(request: Request, run_id: str) -> dict:
    require_passive_importer(request)
    try:
        return cancel_pull_run(DB_PATH, run_id)
    except (KeyError, ArkimeConnectorError) as exc:
        raise _arkime_connector_error(exc) from exc


def require_nmap_assignment_mutator(request: Request) -> str:
    if auth_enabled():
        analyst = request.state.analyst
        if analyst is None:
            raise HTTPException(status_code=401, detail="Authentication required")
        if analyst.get("role") not in {"analyst", "admin"}:
            raise HTTPException(status_code=403, detail="Analyst or administrator role required")
        return analyst["username"]
    return signed_in_username(request) or "local-operator"


def _nmap_assignment_error(exc: Exception) -> HTTPException:
    if isinstance(exc, KeyError):
        return HTTPException(status_code=404, detail=str(exc.args[0]))
    if isinstance(exc, (EvidenceScopeConflict, AssignedNmapConflict)):
        return HTTPException(status_code=409, detail=str(exc))
    message = str(exc)
    status = 409 if any(
        word in message.lower() for word in ("already", "archived", "current", "stale")
    ) else 422
    return HTTPException(status_code=status, detail=message)


@app.get("/api/nmap-assignment-scopes")
def nmap_assignment_scope_options() -> list[dict]:
    return active_assignment_scope_options(DB_PATH)


@app.get("/api/foundation-evidence/scopes")
def foundation_evidence_scope_list(
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> dict:
    return list_foundation_evidence_scopes(DB_PATH, limit=limit, offset=offset)


@app.get("/api/foundation-evidence/scopes/{scope_id}")
def foundation_evidence_scope_detail(
    scope_id: str,
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    pending_limit: int = Query(default=25, ge=1, le=25),
    pending_offset: int = Query(default=0, ge=0),
    history_limit: int = Query(default=25, ge=1, le=25),
    history_offset: int = Query(default=0, ge=0),
    historical_endpoint_limit: int = Query(default=25, ge=1, le=100),
    historical_endpoint_offset: int = Query(default=0, ge=0),
) -> dict:
    try:
        return get_foundation_scope_evidence(
            DB_PATH, scope_id, limit=limit, offset=offset,
            pending_limit=pending_limit, pending_offset=pending_offset,
            history_limit=history_limit, history_offset=history_offset,
            historical_endpoint_limit=historical_endpoint_limit,
            historical_endpoint_offset=historical_endpoint_offset,
        )
    except (KeyError, ValueError) as exc:
        raise _network_scope_error(exc) from exc


@app.get("/api/foundation-evidence/scopes/{scope_id}/endpoints/{entity_id}")
def foundation_evidence_endpoint_detail(
    scope_id: str, entity_id: str,
    limit: int = Query(default=10, ge=1, le=25),
    offset: int = Query(default=0, ge=0),
) -> dict:
    try:
        return get_foundation_endpoint_evidence(
            DB_PATH, scope_id, entity_id, limit=limit, offset=offset,
        )
    except (KeyError, ValueError) as exc:
        raise _network_scope_error(exc) from exc


@app.get(
    "/api/foundation-evidence/scopes/{scope_id}/endpoints/{entity_id}"
    "/latest-observations"
)
def foundation_evidence_latest_observations(
    scope_id: str, entity_id: str,
    limit: int = Query(default=10, ge=1, le=25),
    latest_offset: int = Query(default=0, ge=0),
    confirmed_offset: int = Query(default=0, ge=0),
    unknown_offset: int = Query(default=0, ge=0),
) -> dict:
    try:
        return get_foundation_latest_observations(
            DB_PATH, scope_id, entity_id, limit=limit,
            latest_offset=latest_offset,
            confirmed_offset=confirmed_offset,
            unknown_offset=unknown_offset,
        )
    except (KeyError, ValueError) as exc:
        raise _network_scope_error(exc) from exc


@app.get(
    "/api/foundation-evidence/scopes/{scope_id}/endpoints/{entity_id}"
    "/current-service-states"
)
def foundation_evidence_current_service_states(
    scope_id: str, entity_id: str,
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    selection_revision: str | None = Query(default=None, min_length=64, max_length=64),
) -> dict:
    try:
        return get_foundation_current_service_states(
            DB_PATH, scope_id, entity_id, limit=limit, offset=offset,
            expected_revision=selection_revision,
        )
    except FoundationEvidenceConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except (KeyError, ValueError) as exc:
        raise _network_scope_error(exc) from exc


@app.get(
    "/api/foundation-evidence/scopes/{scope_id}/endpoints/{entity_id}"
    "/services/{protocol}/{port}/last-confirmed-open"
)
def foundation_evidence_last_confirmed_open_service(
    scope_id: str, entity_id: str, protocol: str, port: int,
    limit: int = Query(default=10, ge=1, le=25),
    offset: int = Query(default=0, ge=0),
    unknown_offset: int = Query(default=0, ge=0),
    selection_revision: str | None = Query(default=None, min_length=64, max_length=64),
) -> dict:
    try:
        return get_foundation_last_open_service_observations(
            DB_PATH, scope_id, entity_id, protocol, port, limit=limit,
            offset=offset, unknown_offset=unknown_offset,
            expected_revision=selection_revision,
        )
    except FoundationEvidenceConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except (KeyError, ValueError) as exc:
        raise _network_scope_error(exc) from exc


@app.get("/api/foundation-evidence/scopes/{scope_id}/mac-associations")
def foundation_evidence_mac_associations(
    scope_id: str,
    mac: str = Query(min_length=11, max_length=32),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    selection_revision: str | None = Query(default=None, min_length=64, max_length=64),
) -> dict:
    try:
        return get_foundation_mac_associations(
            DB_PATH,
            scope_id,
            mac,
            limit=limit,
            offset=offset,
            expected_revision=selection_revision,
        )
    except FoundationEvidenceConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except (KeyError, ValueError) as exc:
        raise _network_scope_error(exc) from exc


@app.get(
    "/api/foundation-evidence/scopes/{scope_id}/endpoints/{entity_id}"
    "/assignments/{assignment_id}/assessments/{assessment_id}/services"
)
def foundation_evidence_receipt_services(
    scope_id: str, entity_id: str, assignment_id: str, assessment_id: str,
    limit: int = Query(default=100, ge=1, le=250),
    offset: int = Query(default=0, ge=0),
) -> dict:
    try:
        return get_foundation_receipt_services(
            DB_PATH, scope_id, entity_id, assignment_id, assessment_id,
            limit=limit, offset=offset,
        )
    except (KeyError, ValueError) as exc:
        raise _network_scope_error(exc) from exc


@app.get(
    "/api/foundation-evidence/scopes/{scope_id}/endpoints/{entity_id}"
    "/service-comparison"
)
def foundation_evidence_service_comparison(
    scope_id: str, entity_id: str,
    record_a_assignment_id: str = Query(min_length=1),
    record_a_assessment_id: str = Query(min_length=1),
    record_b_assignment_id: str = Query(min_length=1),
    record_b_assessment_id: str = Query(min_length=1),
    limit: int = Query(default=100, ge=1, le=250),
    offset: int = Query(default=0, ge=0),
) -> dict:
    try:
        return compare_foundation_receipt_services(
            DB_PATH, scope_id, entity_id,
            record_a_assignment_id=record_a_assignment_id,
            record_a_assessment_id=record_a_assessment_id,
            record_b_assignment_id=record_b_assignment_id,
            record_b_assessment_id=record_b_assessment_id,
            limit=limit, offset=offset,
        )
    except (KeyError, ValueError) as exc:
        raise _network_scope_error(exc) from exc


@app.get("/api/nmap-observations/assignments")
def nmap_observation_assignment_list(
    limit: int = Query(default=50, ge=1, le=200),
) -> list[dict]:
    return list_manual_nmap_assignment_statuses(DB_PATH, limit=limit)


@app.get("/api/nmap-observations/{observation_id}/scope-assignment")
def nmap_observation_assignment_status(observation_id: str) -> dict:
    try:
        return get_manual_nmap_assignment_status(DB_PATH, observation_id)
    except (KeyError, ValueError) as exc:
        raise _nmap_assignment_error(exc) from exc


@app.post("/api/nmap-observations/{observation_id}/scope-assignment", status_code=201)
def nmap_observation_scope_assign(
    observation_id: str, request: Request, payload: NmapScopeAssignmentRequest,
) -> dict:
    actor = require_nmap_assignment_mutator(request)
    try:
        get_manual_nmap_assignment_status(DB_PATH, observation_id)
        assign_artifact_scope(
            DB_PATH,
            artifact_observation_id=observation_id,
            scope_id=payload.scope_id,
            actor=actor,
            reason=payload.reason,
            whole_artifact_confirmed=payload.whole_artifact_confirmed,
            expected_scope_version=payload.expected_scope_version,
        )
        response = get_manual_nmap_assignment_status(DB_PATH, observation_id)
        start_derived_job_worker(DB_PATH, DATA_DIR)
        return response
    except (KeyError, ValueError) as exc:
        raise _nmap_assignment_error(exc) from exc


@app.post("/api/nmap-scope-assignments/{assignment_id}/corrections", status_code=201)
def nmap_observation_scope_correct(
    assignment_id: str, request: Request, payload: NmapScopeCorrectionRequest,
) -> dict:
    actor = require_nmap_assignment_mutator(request)
    try:
        eligible = manual_nmap_assignment_for_processing(DB_PATH, assignment_id)
        correct_artifact_scope(
            DB_PATH,
            expected_assignment_id=assignment_id,
            destination_scope_id=payload.destination_scope_id,
            actor=actor,
            reason=payload.reason,
            whole_artifact_confirmed=payload.whole_artifact_confirmed,
            expected_scope_version=payload.expected_scope_version,
        )
        response = get_manual_nmap_assignment_status(
            DB_PATH, eligible["artifact_observation_id"],
        )
        start_derived_job_worker(DB_PATH, DATA_DIR)
        return response
    except (KeyError, ValueError) as exc:
        raise _nmap_assignment_error(exc) from exc


@app.post("/api/nmap-scope-assignments/{assignment_id}/process", status_code=202)
def nmap_observation_scope_process(
    assignment_id: str, payload: SavedAnalysisJobRequest, request: Request,
) -> dict:
    actor = require_nmap_assignment_mutator(request)
    try:
        eligible = manual_nmap_assignment_for_processing(DB_PATH, assignment_id)
        job = enqueue_manual_nmap_scope_job(
            DB_PATH,
            assignment_id,
            request_token=payload.request_token,
            requested_by=actor,
        )
        return {
            "job": job,
            "status": get_manual_nmap_assignment_status(
                DB_PATH, eligible["artifact_observation_id"],
            ),
        }
    except (KeyError, ValueError) as exc:
        raise _nmap_assignment_error(exc) from exc


@app.get("/api/scan-runs/{run_id}/foundation-status")
def automated_scan_foundation_status(run_id: str) -> dict:
    try:
        return get_automated_scan_foundation_status(DB_PATH, run_id)
    except (KeyError, ValueError) as exc:
        raise _nmap_assignment_error(exc) from exc


@app.post("/api/scan-runs/{run_id}/foundation-process", status_code=202)
def automated_scan_foundation_process(
    run_id: str, payload: SavedAnalysisJobRequest, request: Request,
) -> dict:
    actor = require_nmap_assignment_mutator(request)
    try:
        job = enqueue_automated_nmap_scope_job(
            DB_PATH,
            run_id,
            request_token=payload.request_token,
            requested_by=actor,
        )
        return {
            "job": job,
            "status": get_automated_scan_foundation_status(DB_PATH, run_id),
        }
    except (KeyError, ValueError) as exc:
        if isinstance(exc, AutomatedNmapFoundationConflict):
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        raise _nmap_assignment_error(exc) from exc


@app.post("/api/scan-runs/{run_id}/scope-handoff-corrections", status_code=202)
def automated_scan_scope_handoff_correction(
    run_id: str,
    payload: AutomatedNmapScopeCorrectionRequest,
    request: Request,
) -> dict:
    actor = require_admin(request)["username"]
    if payload.confirmed is not True:
        raise HTTPException(
            status_code=422,
            detail="Confirm that this correction uses the scan's exact retained Network Scope",
        )
    try:
        correction = correct_automated_nmap_scope_handoff(
            DB_PATH,
            DATA_DIR,
            run_id,
            actor=actor,
            reason=payload.reason,
            request_token=payload.request_token,
        )
        return {
            "correction": correction,
            "status": get_automated_scan_foundation_status(DB_PATH, run_id),
        }
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc.args[0])) from exc
    except AutomatedNmapScopeCorrectionConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


def _device_observation_error(exc: Exception) -> HTTPException:
    if isinstance(exc, KeyError):
        return HTTPException(status_code=404, detail=str(exc.args[0]))
    if isinstance(exc, DeviceObservationConflict):
        return HTTPException(status_code=409, detail=str(exc))
    message = str(exc)
    status = 409 if any(
        word in message.lower()
        for word in ("already", "archived", "changed", "complete before")
    ) else 422
    return HTTPException(status_code=status, detail=message)


@app.get("/api/device-configs/{run_id}/scope-observations")
def device_scope_observation_status(run_id: str) -> dict:
    try:
        return get_device_observation_status(DB_PATH, run_id)
    except (KeyError, ValueError) as exc:
        raise _device_observation_error(exc) from exc


@app.post("/api/device-configs/{run_id}/scope-observations", status_code=201)
def device_scope_observation_assign(
    run_id: str, request: Request, payload: DeviceScopeAssignmentRequest,
) -> dict:
    actor = require_nmap_assignment_mutator(request)
    try:
        assign_device_scope(
            DB_PATH, run_id=run_id, scope_id=payload.scope_id, actor=actor,
            reason=payload.reason,
            whole_collection_confirmed=payload.whole_collection_confirmed,
        )
        start_derived_job_worker(DB_PATH, DATA_DIR)
        return get_device_observation_status(DB_PATH, run_id)
    except (KeyError, ValueError) as exc:
        raise _device_observation_error(exc) from exc


@app.post(
    "/api/device-scope-assignments/{assignment_id}/corrections", status_code=201,
)
def device_scope_observation_correct(
    assignment_id: str, request: Request, payload: DeviceScopeCorrectionRequest,
) -> dict:
    actor = require_nmap_assignment_mutator(request)
    try:
        assignment = correct_device_scope(
            DB_PATH,
            expected_assignment_id=assignment_id,
            destination_scope_id=payload.destination_scope_id,
            actor=actor,
            reason=payload.reason,
            whole_collection_confirmed=payload.whole_collection_confirmed,
        )
        start_derived_job_worker(DB_PATH, DATA_DIR)
        return get_device_observation_status(DB_PATH, assignment["run_id"])
    except (KeyError, ValueError) as exc:
        raise _device_observation_error(exc) from exc


@app.post("/api/device-configs/{run_id}/scope-observations/recheck")
def device_interface_recheck(
    run_id: str, request: Request, assessment_id: str = Query(min_length=1, max_length=200),
) -> dict:
    from app.interface_recheck import recheck_interfaces

    actor = require_nmap_assignment_mutator(request)
    try:
        return recheck_interfaces(DB_PATH, DATA_DIR, run_id, assessment_id, actor)
    except (KeyError, ValueError) as exc:
        raise _device_observation_error(exc) from exc


@app.get("/api/device-configs/{run_id}/scope-observations/receipts")
def device_scope_observation_receipts(
    run_id: str,
    limit: int = Query(default=100, ge=1, le=250),
    offset: int = Query(default=0, ge=0),
) -> dict:
    try:
        return get_device_interface_receipts(DB_PATH, run_id, limit=limit, offset=offset)
    except (KeyError, ValueError) as exc:
        raise _device_observation_error(exc) from exc


@app.get("/api/device-configs/{run_id}/scope-vlans")
def device_scope_vlan_status(run_id: str) -> dict:
    try:
        return get_device_vlan_observation_status(DB_PATH, run_id)
    except (KeyError, ValueError) as exc:
        raise _device_observation_error(exc) from exc


@app.get("/api/device-configs/{run_id}/scope-vlans/receipts")
def device_scope_vlan_receipts(
    run_id: str,
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> dict:
    try:
        return get_device_vlan_receipts(DB_PATH, run_id, limit=limit, offset=offset)
    except (KeyError, ValueError) as exc:
        raise _device_observation_error(exc) from exc


@app.get("/api/evidence/vlans")
def scoped_vlan_evidence(
    run_id: str | None = Query(default=None, max_length=200),
    scope_id: str | None = Query(default=None, max_length=200),
    state: str | None = Query(default=None, max_length=20),
    search: str | None = Query(default=None, max_length=100),
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    revision: str | None = Query(default=None, min_length=64, max_length=64),
) -> dict:
    try:
        return build_device_vlan_projection(
            DB_PATH, run_id=run_id, scope_id=scope_id, state=state, search=search,
            limit=limit, offset=offset, expected_revision=revision,
        )
    except DeviceVlanProjectionChanged as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


def _scoped_vlan_export(
    *, revision: str, run_id: str | None, scope_id: str | None,
    state: str | None, search: str | None,
) -> dict:
    try:
        return build_device_vlan_export_projection(
            DB_PATH, revision=revision, run_id=run_id, scope_id=scope_id,
            state=state, search=search,
        )
    except DeviceVlanProjectionChanged as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except DeviceVlanProjectionTooLarge as exc:
        raise HTTPException(status_code=413, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


def _bounded_vlan_json(value: dict) -> bytes:
    parts: list[bytes] = []
    size = 0
    for text in json.JSONEncoder(
        ensure_ascii=False, separators=(",", ":"), allow_nan=False,
    ).iterencode(value):
        chunk = text.encode("utf-8")
        size += len(chunk)
        if size > MAX_VLAN_EXPORT_BYTES:
            raise HTTPException(
                status_code=413,
                detail="Scoped VLAN export is too large; narrow it by Network Scope or search",
            )
        parts.append(chunk)
    return b"".join(parts)


class _BoundedVlanCsvBuffer:
    def __init__(self) -> None:
        self.parts = [b"\xef\xbb\xbf"]
        self.size = 3

    def write(self, value: str) -> int:
        chunk = value.encode("utf-8")
        self.size += len(chunk)
        if self.size > MAX_VLAN_EXPORT_BYTES:
            raise HTTPException(
                status_code=413,
                detail="Scoped VLAN export is too large; narrow it by Network Scope or search",
            )
        self.parts.append(chunk)
        return len(value)

    def body(self) -> bytes:
        return b"".join(self.parts)


@app.get("/api/evidence/vlans/export.json")
def export_scoped_vlan_evidence_json(
    revision: str = Query(min_length=64, max_length=64),
    run_id: str | None = Query(default=None, max_length=200),
    scope_id: str | None = Query(default=None, max_length=200),
    state: str | None = Query(default=None, max_length=20),
    search: str | None = Query(default=None, max_length=100),
) -> Response:
    projection = _scoped_vlan_export(
        revision=revision, run_id=run_id, scope_id=scope_id,
        state=state, search=search,
    )
    body = _bounded_vlan_json(projection)
    return Response(
        body,
        media_type="application/json",
        headers={"Content-Disposition": 'attachment; filename="nct-scoped-vlan-evidence.json"'},
    )


@app.get("/api/evidence/vlans/export.csv")
def export_scoped_vlan_evidence_csv(
    revision: str = Query(min_length=64, max_length=64),
    run_id: str | None = Query(default=None, max_length=200),
    scope_id: str | None = Query(default=None, max_length=200),
    state: str | None = Query(default=None, max_length=20),
    search: str | None = Query(default=None, max_length=100),
) -> Response:
    projection = _scoped_vlan_export(
        revision=revision, run_id=run_id, scope_id=scope_id,
        state=state, search=search,
    )
    stream = _BoundedVlanCsvBuffer()
    writer = csv.DictWriter(stream, fieldnames=VLAN_EXPORT_COLUMNS, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(device_vlan_export_rows(projection))
    body = stream.body()
    return Response(
        body,
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="nct-scoped-vlan-evidence.csv"'},
    )


@app.get("/health")
def health() -> dict:
    return {
        "status": "ok",
        "version": APP_VERSION,
        "build_id": BUILD_ID,
        "build_commit": BUILD_COMMIT,
    }


def _lifecycle_probe(name: Literal["startup", "readiness", "liveness"]) -> JSONResponse:
    status_code, body = probe_result(name)
    return JSONResponse(body, status_code=status_code, headers={"Cache-Control": "no-store"})


@app.get("/health/startup")
async def startup_health() -> JSONResponse:
    return _lifecycle_probe("startup")


@app.get("/health/readiness")
async def readiness_health() -> JSONResponse:
    return _lifecycle_probe("readiness")


@app.get("/health/liveness")
async def liveness_health() -> JSONResponse:
    return _lifecycle_probe("liveness")


@app.get("/login", response_class=HTMLResponse)
def login_page() -> HTMLResponse:
    if not auth_enabled():
        return RedirectResponse("/", status_code=303)
    return HTMLResponse('''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>NCT · Sign in</title><style>:root{color-scheme:dark}*{box-sizing:border-box}[hidden]{display:none!important}body{margin:0;min-height:100vh;display:grid;place-items:center;background:#07121a;color:#eaf4f8;font:16px system-ui}.card{width:min(420px,calc(100vw - 32px));padding:28px;border:1px solid #315367;border-radius:14px;background:#0d1c26;box-shadow:0 24px 70px #0009}h1{margin:0;text-align:center;letter-spacing:.25em}p{color:#a9c3cf}form{display:grid;gap:12px}label{font-weight:750}input,button,.button-link{width:100%;padding:12px;border:1px solid #3c6072;border-radius:8px;background:#091722;color:inherit;font:inherit}button{margin-top:6px;background:#57d6bf;color:#06201d;font-weight:850;cursor:pointer}.button-link{display:block;margin-top:12px;text-align:center;text-decoration:none}.bad{color:#ff9f9f}.good{color:#78e4cf}</style></head><body><main class="card"><h1>N C T</h1><p>Network Characterization Tool · Analyst sign in</p><form id="login"><label for="username">Username</label><input id="username" autocomplete="username" required><label for="password">Password</label><input id="password" type="password" autocomplete="current-password" required><div id="status" role="status" aria-live="polite"></div><button id="signIn">Sign in</button></form><a id="recoveryLink" class="button-link" href="/settings/updates" hidden>Open Updates &amp; Recovery</a></main><script>const form=document.getElementById('login'),status=document.getElementById('status'),signIn=document.getElementById('signIn'),recoveryLink=document.getElementById('recoveryLink'),delay=milliseconds=>new Promise(resolve=>setTimeout(resolve,milliseconds));function destination(){const next=new URLSearchParams(location.search).get('next')||'/';return next.startsWith('/')&&!next.startsWith('//')?next:'/'}async function waitForRestart(){let unavailable=false;for(let attempt=0;attempt<90;attempt++){await delay(1000);try{const response=await fetch('/health/readiness',{cache:'no-store'});if(response.ok&&(unavailable||attempt>=4)){location.replace(destination());return}}catch(_){unavailable=true}status.textContent=unavailable?'NCT is restarting. This page will reconnect automatically…':'Administrator verified. Waiting for NCT to finish setup…'}status.textContent='NCT is taking longer than expected to reconnect. Reload this page to check it, or open Updates & Recovery for the saved result.';status.className='bad';recoveryLink.hidden=false;recoveryLink.focus()}form.onsubmit=async event=>{event.preventDefault();status.textContent='Signing in…';status.className='';recoveryLink.hidden=true;signIn.disabled=true;try{const response=await fetch('/api/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:username.value,password:password.value})}),data=await response.json();if(!response.ok){status.textContent=data.detail||'Sign in failed';status.className='bad';signIn.disabled=false;return}if(data.fresh_handoff==='accepted'){status.textContent='Administrator verified. NCT is finishing setup and may restart once. Keep this page open; it will reconnect automatically.';status.className='good';username.disabled=true;password.disabled=true;void waitForRestart();return}if(data.fresh_handoff==='recovery_required'){status.textContent='Sign-in succeeded, but fresh setup could not finish automatically. Open Updates & Recovery, then Open update and recovery workspace, and complete Verify sign-in and finish.';status.className='bad';recoveryLink.hidden=false;recoveryLink.focus();return}location.replace(data.analyst?.role==='individual'?'/access':destination())}catch(_){status.textContent='NCT could not complete sign-in. Check that it is running, then try again.';status.className='bad';signIn.disabled=false}};</script></body></html>''')


@app.post("/api/auth/login")
def login(request: LoginRequest) -> Response:
    if not auth_enabled():
        raise HTTPException(status_code=409, detail="Local authentication is disabled")
    analyst = verify_credentials(DB_PATH, request.username, request.password)
    if analyst is None:
        raise HTTPException(status_code=401, detail="Username or password is incorrect")
    token, expires_at = create_session(DB_PATH, analyst["username"])
    fresh_operation = os.environ.get("NCT_FRESH_HANDOFF_OPERATION", "")
    result = {"authenticated": True, "analyst": analyst, "expires_at": expires_at}
    if re.fullmatch(r"[0-9a-f]{32}", fresh_operation) and analyst.get("role") == "admin":
        try:
            from app.update_transport import local_request
            handoff = local_request(
                os.environ.get("NCT_UPDATE_LAUNCH_SOCKET", "/run/nct-update/launch.sock"),
                "POST", "/fresh-sign-in",
                {"operation_id": fresh_operation, "username": analyst["username"], "session_token": token},
            )
            if handoff.get("accepted") is True and handoff.get("disposition") in {None, "finishing"}:
                result["fresh_handoff"] = "accepted"
            elif handoff == {"accepted": False, "disposition": "not_applicable"}:
                result["fresh_handoff"] = "not_applicable"
            else:
                result["fresh_handoff"] = "recovery_required"
        except OSError:
            completion = DATA_DIR / "recovery" / "fresh-handoff-complete.json"
            try:
                saved = json.loads(completion.read_text(encoding="utf-8"))
                completed = (
                    not completion.is_symlink()
                    and saved == {
                        "contract": "nct-fresh-handoff-complete-v1",
                        "operation_id": fresh_operation,
                    }
                )
            except (OSError, ValueError, TypeError):
                completed = False
            result["fresh_handoff"] = "not_applicable" if completed else "recovery_required"
        except ValueError:
            # Authentication remains successful. The independent console keeps
            # the paused operation available when exact fresh proof is refused.
            result["fresh_handoff"] = "recovery_required"
    response = JSONResponse(result)
    response.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=session_hours() * 3600,
        httponly=True,
        secure=cookie_secure(),
        samesite="strict",
        path="/",
    )
    return response


@app.post("/api/auth/logout")
def logout(request: Request) -> Response:
    end_session(DB_PATH, request.cookies.get(SESSION_COOKIE))
    response = JSONResponse({"authenticated": False})
    response.delete_cookie(SESSION_COOKIE, path="/", samesite="strict")
    return response


@app.get("/api/auth/me")
def current_analyst(request: Request) -> dict:
    return {
        "authentication_enabled": auth_enabled(),
        "analyst": request.state.analyst,
        "active_collection": active_collection_status(),
        "collection_pause": collection_pause_summary(
            DATA_DIR, cancellation_review=cancellation_review_required()
        ),
    }


@app.get("/assets/nct-session.js")
def account_controls_script() -> Response:
    return session_script()


@app.get("/assets/nct-scan-references.js")
def scan_reference_controls_script() -> Response:
    return scan_references_script()


@app.get("/assets/nct-view-preferences.js")
def analyst_view_preferences_script() -> Response:
    return view_preferences_script()


@app.get("/assets/nct-evidence-retirement.js", include_in_schema=False)
def evidence_retirement_script() -> Response:
    from app.evidence_retirement_ui import retirement_script

    return retirement_script()


@app.get("/assets/arkime-betrayed-owl.png", include_in_schema=False)
def arkime_betrayed_owl() -> FileResponse:
    return FileResponse(
        Path(__file__).with_name("assets") / "arkime-betrayed-owl.png",
        media_type="image/png",
        headers={"Cache-Control": "public, max-age=31536000, immutable"},
    )


@app.get("/admin/users", response_class=HTMLResponse)
def analyst_accounts_page(request: Request) -> HTMLResponse:
    require_admin(request)
    return analyst_admin_page()


def require_admin(request: Request) -> dict:
    analyst = request.state.analyst
    if analyst is None or analyst.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Administrator role required")
    return analyst


@app.get("/api/auth/users")
def analyst_users(request: Request) -> list[dict]:
    require_admin(request)
    return list_users(DB_PATH)


@app.post("/api/auth/users")
def add_analyst_user(request: Request, user: AnalystUserRequest) -> dict:
    actor = require_admin(request)
    try:
        return create_user(DB_PATH, **user.model_dump(), created_by=actor["username"])
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/api/auth/users/{username}/state")
def change_analyst_user_state(
    request: Request, username: str, state: AnalystUserStateRequest
) -> dict:
    actor = require_admin(request)
    if state.disabled and username.strip().lower() == actor["username"]:
        raise HTTPException(status_code=409, detail="You cannot disable your active account")
    try:
        return set_user_disabled(
            DB_PATH,
            username=username,
            disabled=state.disabled,
            actor=actor["username"],
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.post("/api/auth/users/{username}/password")
def change_analyst_password(
    request: Request, username: str, reset: AnalystPasswordResetRequest
) -> dict:
    actor = require_admin(request)
    try:
        return reset_user_password(
            DB_PATH,
            username=username,
            password=reset.password,
            actor=actor["username"],
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.get("/api/auth/audit")
def analyst_account_audit(request: Request, limit: int = 200) -> list[dict]:
    require_admin(request)
    return auth_audit_history(DB_PATH, limit)


@app.get("/api/workspaces/layouts")
def workspace_layouts(request: Request) -> dict:
    if not auth_enabled():
        return {"server_persistence": False, "layouts": []}
    analyst = request.state.analyst
    return {
        "server_persistence": True,
        "analyst": analyst,
        "layouts": list_layouts(DB_PATH, analyst["username"]),
        "map_preferences": map_preferences(DB_PATH, analyst["username"]),
    }


@app.post("/api/workspaces/map-preferences")
def store_map_preferences(request: Request, preferences: MapPreferences) -> dict:
    if not auth_enabled() or request.state.analyst is None:
        raise HTTPException(status_code=409, detail="Personal preferences require authenticated mode")
    try:
        return save_map_preferences(DB_PATH, request.state.analyst["username"], preferences)
    except ViewPreferenceConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/api/workspaces/layouts")
def store_workspace_layout(request: Request, layout: WorkspaceLayoutRequest) -> dict:
    if not auth_enabled() or request.state.analyst is None:
        raise HTTPException(status_code=409, detail="Server workspaces require authenticated mode")
    try:
        return save_layout(
            DB_PATH,
            owner=request.state.analyst["username"],
            **layout.model_dump(),
        )
    except WorkspaceConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Personal layout not found") from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.delete("/api/workspaces/layouts/{layout_id}")
def remove_workspace_layout(request: Request, layout_id: str, expected_version: int) -> dict:
    if not auth_enabled() or request.state.analyst is None:
        raise HTTPException(status_code=409, detail="Server workspaces require authenticated mode")
    try:
        return delete_layout(
            DB_PATH,
            owner=request.state.analyst["username"],
            layout_id=layout_id,
            expected_version=expected_version,
        )
    except WorkspaceConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Personal layout not found") from exc


@app.post("/api/workspaces/layouts/{layout_id}/publish")
def share_workspace_layout(
    request: Request, layout_id: str, publish: WorkspacePublishRequest
) -> dict:
    actor = require_admin(request)
    try:
        return publish_layout(
            DB_PATH,
            layout_id=layout_id,
            actor=actor["username"],
            shared=publish.shared,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Layout not found") from exc


@app.post("/api/workspaces/layouts/{layout_id}/default")
def make_workspace_layout_default(request: Request, layout_id: str) -> dict:
    if not auth_enabled() or request.state.analyst is None:
        raise HTTPException(status_code=409, detail="Server workspaces require authenticated mode")
    try:
        return set_default_layout(
            DB_PATH, owner=request.state.analyst["username"], layout_id=layout_id
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Visible layout not found") from exc


@app.post("/api/workspaces/layouts/default/clear")
def clear_workspace_layout_default(request: Request) -> dict:
    if not auth_enabled() or request.state.analyst is None:
        raise HTTPException(status_code=409, detail="Server workspaces require authenticated mode")
    return set_default_layout(
        DB_PATH, owner=request.state.analyst["username"], layout_id=None
    )


@app.get("/api/workspaces/views/{page}")
def analyst_view_workspace(request: Request, page: Literal["hunt", "analyze"]) -> dict:
    if not auth_enabled() or request.state.analyst is None:
        return {
            "server_persistence": False,
            "page": page,
            "preference": None,
            "presets": [],
        }
    result = get_view_workspace(
        DB_PATH, owner=request.state.analyst["username"], page=page
    )
    result["server_persistence"] = True
    return result


@app.get("/api/workspaces/shell-preferences")
def analyst_shell_preference(request: Request) -> dict:
    if not auth_enabled() or request.state.analyst is None:
        return {
            "server_persistence": False,
            "preference_owner": None,
            "preference": None,
        }
    return {
        "server_persistence": True,
        "preference_owner": request.state.analyst["username"],
        "preference": get_shell_preference(
            DB_PATH, owner=request.state.analyst["username"]
        ),
    }


@app.put("/api/workspaces/shell-preferences")
def store_analyst_shell_preference(
    request: Request, preference: AnalystShellPreferenceRequest
) -> dict:
    if not auth_enabled() or request.state.analyst is None:
        raise HTTPException(
            status_code=409, detail="Personal interface preferences require authenticated mode"
        )
    try:
        return save_shell_preference(
            DB_PATH,
            owner=request.state.analyst["username"],
            snapshot=preference.snapshot,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.get("/api/workspaces/shared-themes")
def shared_analyst_themes(request: Request) -> dict:
    if not auth_enabled() or request.state.analyst is None:
        return {"sharing_enabled": False, "themes": []}
    return {"sharing_enabled": True, "themes": list_shared_themes(DB_PATH)}


@app.post("/api/workspaces/shared-themes")
def share_analyst_theme(request: Request, theme: AnalystSharedThemeRequest) -> dict:
    if not auth_enabled() or request.state.analyst is None:
        raise HTTPException(
            status_code=409, detail="Theme sharing requires authenticated mode"
        )
    try:
        return publish_shared_theme(
            DB_PATH,
            owner=request.state.analyst["username"],
            **theme.model_dump(),
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.delete("/api/workspaces/shared-themes/{theme_id}")
def unshare_analyst_theme(request: Request, theme_id: str) -> dict:
    if not auth_enabled() or request.state.analyst is None:
        raise HTTPException(
            status_code=409, detail="Theme sharing requires authenticated mode"
        )
    if not delete_shared_theme(
        DB_PATH, owner=request.state.analyst["username"], theme_id=theme_id
    ):
        raise HTTPException(status_code=404, detail="Shared theme not found")
    return {"deleted": True}


@app.get("/api/workspaces/achievements")
def analyst_achievements(request: Request) -> dict:
    if not auth_enabled() or request.state.analyst is None:
        return {"server_persistence": False, "achievements": []}
    return {
        "server_persistence": True,
        "achievements": list_achievements(
            DB_PATH, owner=request.state.analyst["username"]
        ),
    }


@app.post("/api/workspaces/achievements/{achievement_id}/unlock")
def record_analyst_achievement(
    request: Request, achievement_id: str, payload: AchievementUnlockRequest
) -> dict:
    if not auth_enabled() or request.state.analyst is None:
        raise HTTPException(
            status_code=409, detail="Achievement profiles require authenticated mode"
        )
    try:
        achievement, newly_unlocked = unlock_achievement(
            DB_PATH,
            owner=request.state.analyst["username"],
            achievement_id=achievement_id,
            context=payload.context,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Unknown achievement") from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {"achievement": achievement, "newly_unlocked": newly_unlocked}


@app.put("/api/workspaces/views/{page}")
def store_analyst_view_preference(
    request: Request,
    page: Literal["hunt", "analyze"],
    preference: AnalystViewPreferenceRequest,
) -> dict:
    if not auth_enabled() or request.state.analyst is None:
        raise HTTPException(status_code=409, detail="Personal views require authenticated mode")
    try:
        return save_view_preference(
            DB_PATH,
            owner=request.state.analyst["username"],
            page=page,
            **preference.model_dump(),
        )
    except ViewPreferenceConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/api/workspaces/views/{page}/presets")
def store_analyst_filter_preset(
    request: Request,
    page: Literal["hunt", "analyze"],
    preset: AnalystFilterPresetRequest,
) -> dict:
    if not auth_enabled() or request.state.analyst is None:
        raise HTTPException(status_code=409, detail="Personal presets require authenticated mode")
    try:
        return save_filter_preset(
            DB_PATH,
            owner=request.state.analyst["username"],
            page=page,
            **preset.model_dump(),
        )
    except ViewPreferenceConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Personal preset not found") from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.delete("/api/workspaces/views/{page}/presets/{preset_id}")
def remove_analyst_filter_preset(
    request: Request,
    page: Literal["hunt", "analyze"],
    preset_id: str,
    expected_version: int,
) -> dict:
    if not auth_enabled() or request.state.analyst is None:
        raise HTTPException(status_code=409, detail="Personal presets require authenticated mode")
    try:
        return delete_filter_preset(
            DB_PATH,
            owner=request.state.analyst["username"],
            page=page,
            preset_id=preset_id,
            expected_version=expected_version,
        )
    except ViewPreferenceConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Personal preset not found") from exc


@app.get("/api/workspaces/scan-draft")
def personal_scan_draft(request: Request) -> dict:
    analyst = request.state.analyst
    if not auth_enabled():
        analyst = {"username": "local-operator"}
    if analyst is None:
        return {"server_persistence": False, "draft": None}
    return {
        "server_persistence": True,
        "draft": get_scan_draft(DB_PATH, analyst["username"]),
    }


@app.put("/api/workspaces/scan-draft")
def store_personal_scan_draft(request: Request, draft: ScanDraftRequest) -> dict:
    analyst = request.state.analyst
    if not auth_enabled():
        analyst = {"username": "local-operator"}
    if analyst is None:
        raise HTTPException(status_code=409, detail="Personal drafts require authenticated mode")
    try:
        return save_scan_draft(
            DB_PATH,
            owner=analyst["username"],
            snapshot=draft.snapshot,
            expected_version=draft.expected_version,
        )
    except DraftConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.delete("/api/workspaces/scan-draft")
def remove_personal_scan_draft(request: Request) -> dict:
    analyst = request.state.analyst
    if not auth_enabled():
        analyst = {"username": "local-operator"}
    if analyst is None:
        raise HTTPException(status_code=409, detail="Personal drafts require authenticated mode")
    return {
        "owner": analyst["username"],
        "deleted": delete_scan_draft(DB_PATH, analyst["username"]),
    }


def investigation_notes_analyst(request: Request) -> dict | None:
    if not auth_enabled():
        return {
            "username": "local-operator",
            "display_name": "Local operator",
            "role": "admin",
        }
    return request.state.analyst


@app.get("/api/workspaces/notes")
def investigation_notes(request: Request, page: str | None = None) -> dict:
    analyst = investigation_notes_analyst(request)
    if analyst is None:
        return {"server_persistence": False, "notes": []}
    return {
        "server_persistence": True,
        "analyst": analyst,
        "notes": list_notes(DB_PATH, analyst["username"], page),
    }


@app.post("/api/workspaces/notes")
def store_investigation_note(
    request: Request, note: InvestigationNoteRequest
) -> dict:
    analyst = investigation_notes_analyst(request)
    if analyst is None:
        raise HTTPException(status_code=409, detail="Investigation notes require authenticated mode")
    try:
        return save_note(
            DB_PATH,
            owner=analyst["username"],
            **note.model_dump(),
        )
    except NoteConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Personal note not found") from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.delete("/api/workspaces/notes/{note_id}")
def remove_investigation_note(
    request: Request,
    note_id: str,
    expected_version: int,
    branch_revision: str | None = None,
) -> dict:
    analyst = investigation_notes_analyst(request)
    if analyst is None:
        raise HTTPException(status_code=409, detail="Investigation notes require authenticated mode")
    try:
        return delete_note(
            DB_PATH,
            owner=analyst["username"],
            note_id=note_id,
            expected_version=expected_version,
            branch_revision=branch_revision,
        )
    except NoteConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Personal note not found") from exc


@app.get("/api/workspaces/notes/{note_id}/branch-preview")
def investigation_note_branch_preview(request: Request, note_id: str) -> dict:
    analyst = investigation_notes_analyst(request)
    if analyst is None:
        raise HTTPException(status_code=409, detail="Investigation notes require authenticated mode")
    try:
        return preview_note_branch(
            DB_PATH,
            owner=analyst["username"],
            note_id=note_id,
        )
    except NoteConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Personal note not found") from exc


@app.post("/api/workspaces/notes/{note_id}/share")
def change_investigation_note_sharing(
    request: Request, note_id: str, sharing: InvestigationNoteShareRequest
) -> dict:
    analyst = investigation_notes_analyst(request)
    if analyst is None:
        raise HTTPException(status_code=409, detail="Investigation notes require authenticated mode")
    try:
        return share_note(
            DB_PATH,
            owner=analyst["username"],
            note_id=note_id,
            expected_version=sharing.expected_version,
            shared=sharing.shared,
            page=sharing.page,
            branch_revision=sharing.branch_revision,
        )
    except NoteConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Personal note not found") from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.get("/api/workspaces/notes/{note_id}/export")
def export_investigation_note(
    request: Request, note_id: str, page: str | None = None
) -> Response:
    analyst = investigation_notes_analyst(request)
    if analyst is None:
        raise HTTPException(status_code=409, detail="Investigation notes require authenticated mode")
    try:
        title, markdown = export_note_markdown(
            DB_PATH,
            viewer=analyst["username"],
            note_id=note_id,
            page=page,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Visible note not found") from exc
    filename = safe_name(title, "nct-notes") + ".md"
    return Response(
        markdown,
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.get("/api/os-overrides")
def get_os_overrides() -> list[dict]:
    return list_os_overrides(DB_PATH)


@app.get("/api/os-overrides/history")
def get_os_override_history(identity_key: str) -> list[dict]:
    return os_override_history(DB_PATH, identity_key)


@app.post("/api/os-overrides")
def save_os_override(http_request: Request, request: OsOverrideRequest) -> dict:
    try:
        values = request.model_dump()
        if http_request.state.analyst:
            values["analyst"] = http_request.state.analyst["username"]
        return set_os_override(DB_PATH, **values)
    except OsDecisionConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.delete("/api/os-overrides/{identity_key}")
def remove_os_override(
    http_request: Request, identity_key: str, request: OsOverrideDeleteRequest
) -> dict:
    try:
        analyst = (
            http_request.state.analyst["username"]
            if http_request.state.analyst else request.analyst
        )
        return delete_os_override(
            DB_PATH, identity_key, analyst=analyst, reason=request.reason, ip=request.ip, mac=request.mac,
            scope_id=request.scope_id, expected_revision=request.expected_revision, import_sha256=request.import_sha256,
        )
    except OsDecisionConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="OS correction not found") from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.get("/api/os-inference-reviews/history")
def get_os_inference_review_history(identity_key: str) -> list[dict]:
    return inference_review_history(DB_PATH, identity_key)


@app.post("/api/os-inference-reviews")
def save_os_inference_review(
    http_request: Request, request: OsInferenceReviewRequest
) -> dict:
    try:
        values = request.model_dump()
        if http_request.state.analyst:
            values["analyst"] = http_request.state.analyst["username"]
        return set_inference_review(DB_PATH, **values)
    except OsDecisionConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/api/packages")
def create_package(http_request: Request, spec: CampaignSpec) -> StreamingResponse:
    try:
        fields = ["created_by"]
        if spec.scheduled:
            fields.append("scheduled_by")
        spec = bind_signed_in_actor(http_request, spec, *fields)
        filename, content = build_package(spec)
        digest = sha256_bytes(content)
        stored_name = f"{Path(filename).stem}-{digest[:12]}.zip"
        with connect_database(DB_PATH) as db:
            db.execute("BEGIN IMMEDIATE")
            _certify_campaign_mission_on_connection(spec, db)
            (PACKAGE_DIR / stored_name).write_bytes(content)
    except (
        CollectionSafetySetupIncomplete,
        MissionEnvironmentConflict,
        SavedNetworkScopeConflict,
    ) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return StreamingResponse(
        io.BytesIO(content),
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Server-Package": f"/opt/nmap-analyzer/data/packages/{stored_name}",
        },
    )


@app.post("/api/preview")
def preview_commands(spec: CampaignSpec) -> dict:
    try:
        mission_review = certify_campaign_mission(spec)
        _, flags, chunks = build_scan_plan(spec)
        profile = resolve_campaign_profile(spec)
    except (
        CollectionSafetySetupIncomplete,
        MissionEnvironmentConflict,
        SavedNetworkScopeConflict,
    ) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    commands = [chunk["linux_command"] for chunk in chunks]
    phase_count = sum(len(chunk["nmap_phases"]) for chunk in chunks)
    return {
        "profile": profile["name"],
        "profile_id": profile["profile_id"],
        "profile_version": profile["version"],
        "coverage": scan_coverage(profile["settings"]),
        "nmap_flags": flags,
        "execution_mode": (
            "split_protocol_phases"
            if requires_split_protocol_phases(profile["settings"])
            else "single_command"
        ),
        "nmap_phase_flags": [
            {"protocol": phase["protocol"], "flags": phase["flags"]}
            for phase in (chunks[0]["nmap_phases"] if chunks else [])
        ],
        "mission_environment_review": mission_review,
        "command_count": phase_count,
        "commands": commands,
        "copy_text": "\n".join(commands),
    }


@app.post("/api/import")
@guarded_evidence_mutation(lambda *args, **kwargs: DB_PATH)
async def import_xml(request: Request, file: Annotated[UploadFile, File()]) -> dict:
    content = await file.read()
    if not content:
        raise HTTPException(status_code=422, detail="The uploaded file is empty")
    if len(content) > 100 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="The XML file exceeds the 100 MB import limit")

    digest = sha256_bytes(content)
    original_name = safe_name(file.filename or "scan.xml", "scan.xml")
    original_upload_name = file.filename or "scan.xml"
    actor = signed_in_username(request)
    observed_at = utc_now()

    with connect_database(DB_PATH) as db:
        existing = db.execute(
            """
            SELECT filename, stored_path, imported_at, analysis_json, metadata_json
            FROM imports WHERE sha256 = ?
            """,
            (digest,),
        ).fetchone()

    if existing is not None:
        try:
            analysis = json.loads(existing[3])
            metadata = json.loads(existing[4] or "{}")
        except (TypeError, json.JSONDecodeError) as exc:
            raise HTTPException(
                status_code=500,
                detail="The retained analysis for this artifact is unreadable",
            ) from exc
        imported_at = existing[2]
    else:
        try:
            analysis = parse_xml(content)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        imported_at = observed_at
        imported_moment = datetime.fromisoformat(imported_at)
        metadata = {
            "display_name": scan_display_name(Path(original_name).stem, when=imported_moment),
            "created_at": imported_at,
            "created_by": actor or "imported file",
            "scheduled": False,
            "scheduled_by": None,
            "executed_by": None,
            "execution_method": "imported",
            "source_filename": original_name,
            "coverage": analysis.get("coverage", {}),
        }

    artifact = register_artifact_bytes(
        db_path=DB_PATH,
        content=content,
        source_kind="nmap_import",
        source_ref=f"upload:{uuid.uuid4().hex}",
        original_filename=original_upload_name,
        media_type=file.content_type or "application/xml",
        actor=actor,
        metadata={
            "import_sha256": digest,
            "duplicate_import": existing is not None,
        },
        observed_at=observed_at,
        pipeline_policy_version=NMAP_INGESTION_POLICY_VERSION,
    )
    stored_path = Path(artifact["canonical_path"])

    if existing is None:
        with connect_database(DB_PATH) as db:
            db.execute(
                """
                INSERT INTO imports (
                    sha256, filename, stored_path, imported_at, analysis_json, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    digest,
                    original_name,
                    str(stored_path),
                    imported_at,
                    json.dumps(analysis),
                    json.dumps(metadata),
                ),
            )

    annotate_scan_scope(analysis, retained_nmap_import_scopes(DB_PATH, [digest]).get(digest))
    response_analysis = enrich_analysis_macs(
        analysis,
        direct_source_label=original_name,
        direct_source_url=f"/api/imports/{digest}/raw",
    )
    apply_analysis_os_overrides(response_analysis, DB_PATH)
    apply_analysis_host_identities(response_analysis, DB_PATH, import_sha256=digest)
    return {
        "sha256": digest,
        "duplicate": existing is not None,
        "artifact_duplicate": artifact["duplicate"],
        "artifact_observation_id": artifact["observation_id"],
        "original_preserved": True,
        "imported_at": imported_at,
        "metadata": metadata,
        "analysis": response_analysis,
    }

@app.get("/api/retained-host-scan")
def retained_host_scan(ip: str, scope: str, offset: int = 0, revision: str = "") -> dict:
    try:
        address = str(ipaddress.ip_address(ip))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="Choose one IP address") from exc
    if not scope.strip() or scope == "unresolved" or "%" in address or offset < 0:
        raise HTTPException(status_code=422, detail="Choose one Network Scope and IP address")
    try:
        return latest_prepared_host_scan(DB_PATH, DATA_DIR, scope, address, offset=offset, revision=revision)
    except (ValueError, KeyError, OSError) as exc:
        raise HTTPException(status_code=409, detail="Saved scan history could not be verified. Retry.") from exc


@app.get("/api/scan-runs/{run_id}/analysis")
def analyze_scan_run(run_id: str) -> dict:
    try:
        retained = load_prepared_scan_group(DB_PATH, DATA_DIR, run_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Scan run not found") from exc
    except RetainedScanAnalysisUnavailable as exc:
        raise HTTPException(
            status_code=409, detail={"code": exc.code, "message": str(exc)},
        ) from exc
    group = retained["manifests"]
    manifest = next(item for item in group if item["run_id"] == run_id)
    analysis = retained["analysis"]
    description = retained["group"]
    network_scope = _shared_run_scope(group)
    current_annotations = _read_current_scan_annotations(analysis, network_scope)
    return {
        "run_id": run_id,
        "display_name": manifest.get("display_name") or f"Scan {run_id[:8]}",
        "comparison_name": _comparison_name(group, description),
        "metadata": {**manifest, "group": description},
        "current_network_scope": network_scope,
        "analysis": analysis,
        "saved_result_provenance": retained["provenance"],
        "current_annotations": current_annotations,
    }


def _read_current_scan_annotations(analysis: dict, scope: dict | None = None) -> list[dict]:
    """Read current analyst decisions without initializing or mutating storage."""
    if not DB_PATH.is_file():
        return []
    hosts = analysis.get("hosts") or []
    annotations: dict[str, dict] = {
        str(host.get("ip") or ""): {"ip": str(host.get("ip") or "")}
        for host in hosts if host.get("ip")
    }
    if not annotations:
        return []
    if scope:
        from app.scoped_hostnames import approved_scoped_names

        from app.host_identities import matches_reviewed_observation

        originals = {str(host.get("ip")): host for host in hosts}
        for (_, ip), identity in approved_scoped_names(DB_PATH, scope["scope_id"]).items():
            if ip in annotations and matches_reviewed_observation(originals[ip], identity):
                annotations[ip].update(scope, analyst_hostname=identity)
    with connect_database(DB_PATH, read_only=True) as db:
        db.row_factory = sqlite3.Row
        tables = {
            row[0] for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        if "host_os_overrides" in tables:
            from app.identity_overrides import matching_os_decision, unambiguous_os_decisions

            by_key = unambiguous_os_decisions(
                db, (dict(row) for row in db.execute("SELECT * FROM host_os_overrides")),
                hosts,
            )
            for host in hosts:
                ip = str(host.get("ip") or "")
                value = matching_os_decision(by_key, host, (scope or {}).get("scope_id"))
                if value and ip in annotations:
                    annotations[ip]["analyst_os_override"] = value
    return [
        value for value in annotations.values()
        if len(value) > 1
    ]


def _shared_run_scope(manifests: list[dict], scopes: dict[str, dict] | None = None) -> dict | None:
    run_ids = [item["run_id"] for item in manifests]
    if not run_ids:
        return None
    current = retained_nmap_run_scopes(DB_PATH, run_ids) if scopes is None else scopes
    first = current.get(run_ids[0])
    return first if first is not None and all(current.get(run_id) == first for run_id in run_ids) else None


def _require_matching_comparison_scope(before: list[dict], after: list[dict]) -> dict | None:
    scopes = retained_nmap_run_scopes(DB_PATH, [item["run_id"] for item in before + after])
    first, second = _shared_run_scope(before, scopes), _shared_run_scope(after, scopes)
    if scopes and (first is None or second is None or first["scope_id"] != second["scope_id"]):
        raise HTTPException(status_code=422, detail="Choose two saved results from the same Network Scope.")
    return first


def _run_group_analysis(manifests: list[dict], scopes: dict[str, dict] | None = None, *,
                        scan_runs: dict | None = None, parts: list | None = None) -> dict:
    init_poc_storage(DB_PATH)
    analyses = []
    if scopes is None:
        scopes = retained_nmap_run_scopes(DB_PATH, [item["run_id"] for item in manifests])
    for manifest in manifests:
        xml_path = run_directory(manifest["run_id"]) / "scan.xml"
        if not xml_path.is_file():
            raise FileNotFoundError(manifest["run_id"])
        registry = manifest.get("artifact_registry") or {}
        registration_expected = any(
            isinstance(item, dict) and item.get("filename") == "scan.xml"
            for item in (registry.get("files") or [])
        )
        result = analyze_scan_run_nmap_base(
            DB_PATH,
            manifest["run_id"],
            xml_path,
            registration_expected=registration_expected,
        )
        analysis = result["payload"]
        if manifest["run_id"] in scopes:
            analysis = annotate_scan_scope(
                {**analysis, "hosts": [dict(host) for host in analysis.get("hosts") or []]},
                scopes[manifest["run_id"]],
            )
        if parts is not None:
            parts.append((manifest["run_id"], [dict(host) for host in analysis.get("hosts") or []]))
        if scan_runs is not None:
            for host in analysis.get("hosts") or []:
                scan_runs.setdefault(scoped_address(host), set()).add(("nmap_scan", manifest["run_id"]))
        analyses.append(analysis)
    from app.nmap_phase_evidence import review_scan_group
    with connect_database(DB_PATH, read_only=True) as db:
        db.execute("BEGIN")
        views = review_scan_group(db, DB_PATH, manifests, data_dir=DATA_DIR, analyses=analyses)
        return merge_scan_group(analyses, views)


def _run_group_analysis_with_overrides(
    manifests: list[dict], *, scopes: dict[str, dict] | None = None,
    identities: dict[tuple[str, str], dict] | None = None,
) -> dict:
    """Apply current analyst identity only to presentation/correlation views."""
    parts = [] if len(manifests) > 1 else None
    scan_runs = {} if parts is None else None
    analysis = _run_group_analysis(manifests, scopes, scan_runs=scan_runs, parts=parts)
    if parts:
        from app.scoped_hostnames import approved_scoped_names

        # A multipart report may describe different occupants of one address.
        # Apply the review to each contributing observation before merging.
        if identities is None:
            identities = approved_scoped_names(DB_PATH, for_scans=True)
        apply_analysis_os_overrides({"hosts": [host for _, hosts in parts for host in hosts]}, DB_PATH)
        for run, hosts in parts:
            members = {scoped_address(host): {("nmap_scan", run)} for host in hosts}
            apply_analysis_host_identities({"hosts": hosts}, DB_PATH, identities=identities, scan_runs=members)
        return {**analysis, "_scan_parts": parts}
    apply_analysis_os_overrides(analysis, DB_PATH)
    return apply_analysis_host_identities(analysis, DB_PATH, identities=identities, scan_runs=scan_runs)


def _comparison_evidence(manifests: list[dict], description: dict | None = None) -> dict:
    description = description or describe_run_group(manifests)
    return {
        "label": description.get("display_name") or "Automated scan",
        "run_ids": description.get("run_ids") or [],
        "sources": [
            {
                "label": f"{item.get('display_name') or item['run_id']} XML",
                "url": f"/api/scan-runs/{item['run_id']}/artifacts/xml",
                "analysis_url": f"/analysis?run={item['run_id']}",
                "run_id": item["run_id"],
                "timestamp": item.get("completed_at") or None,
            }
            for item in manifests
        ],
    }


def _comparison_name(manifests: list[dict], description: dict | None = None) -> str:
    description = description or describe_run_group(manifests)
    first = manifests[0]
    mode = "Scheduled" if first.get("scheduled") or first.get("schedule_id") else "Manual"
    profile = first.get("profile") or first.get("profile_name") or "Run-specific"
    version = first.get("profile_version")
    profile_label = f"{profile} v{version}" if version else profile
    scope = ", ".join(description.get("scope", {}).get("targets") or []) or "scope unavailable"
    completed = description.get("completed_at") or description.get("created_at") or "time unavailable"
    return f"{description.get('display_name') or 'Scan'} · {mode} · {completed} · {scope} · {profile_label}"


def _prepared_scan_group_or_http(run_id: str) -> dict:
    try:
        return load_prepared_scan_group(DB_PATH, DATA_DIR, run_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Scan run not found") from exc
    except RetainedScanAnalysisUnavailable as exc:
        raise HTTPException(
            status_code=409, detail={"code": exc.code, "message": str(exc)},
        ) from exc


def _require_completed_source_manifests(
    manifests: list[dict], *, capability: str,
) -> list[dict]:
    if not manifests or any(str(item.get("status") or "") != "completed" for item in manifests):
        raise HTTPException(
            status_code=409,
            detail={
                "code": "source_outcome_ineligible",
                "message": (
                    f"{capability} requires a successfully completed saved scan. "
                    "An unsuccessful source may be opened only as its exact local XML result in Analyze."
                ),
            },
        )
    return manifests


def _completed_prepared_scan_group_or_http(run_id: str, *, capability: str) -> dict:
    retained = _prepared_scan_group_or_http(run_id)
    _require_completed_source_manifests(retained["manifests"], capability=capability)
    return retained


def _enforce_comparison_bounds(result: dict) -> None:
    """Keep one interactive response within reviewed memory and display bounds."""
    host_identities: set[str] = set()
    for collection in (
        "hosts_added", "hosts_removed", "hosts_not_assessed", "hosts_changed", "coverage_only_hosts",
        "path_assessments_not_assessed",
    ):
        for index, host in enumerate(result.get(collection) or []):
            identity = host.get("key") or host.get("ip")
            host_identities.add(
                f"host:{identity}" if identity else f"{collection}:{index}"
            )
    port_rows = 0
    for group in ("findings_added", "findings_removed", "findings_changed",
                  "findings_not_assessed", "host_category_changes"):
        rows = result.get(group) or []
        if group != "host_category_changes":
            port_rows += len(rows)
        for index, row in enumerate(rows):
            finding = row.get("finding") or row
            identity = finding.get("host_key") or finding.get("ip")
            host_identities.add(f"host:{identity}" if identity else f"{group}:{index}")
    host_rows = len(host_identities)
    port_rows += sum(len(host.get("ports") or []) for host in (result.get("hosts_added") or []))
    port_rows += sum(len(host.get("ports") or []) for host in (result.get("hosts_removed") or []))
    port_rows += sum(len(host.get("ports") or []) for host in (result.get("hosts_not_assessed") or []))
    port_rows += sum(
        len(host.get("port_deltas") or []) + len(host.get("service_changes") or [])
        for group in ("hosts_changed", "coverage_only_hosts")
        for host in (result.get(group) or [])
    )
    if host_rows > MAX_COMPARISON_HOST_DETAILS or port_rows > MAX_COMPARISON_PORT_DETAILS:
        raise HTTPException(
            status_code=422,
            detail=(
                "This comparison is too large for one interactive page. Narrow the "
                "Network Scope or compare smaller saved scans."
            ),
        )


def _bounded_compare(*args, **kwargs) -> dict:
    try:
        result = compare_analyses(
            *args,
            **kwargs,
            max_host_details=MAX_COMPARISON_HOST_DETAILS,
            max_port_details=MAX_COMPARISON_PORT_DETAILS,
        )
    except ComparisonLimitExceeded as exc:
        raise HTTPException(
            status_code=422,
            detail=(
                "This comparison is too large for one interactive page. Narrow the "
                "Network Scope or compare smaller saved scans."
            ),
        ) from exc
    _enforce_comparison_bounds(result)
    return result


def _require_active_hunting_run_ids(run_ids: list[str]) -> None:
    """Fail closed when any exact automated-scan encounter is retired."""
    exact_run_ids = sorted(set(str(item) for item in run_ids if item))
    if not exact_run_ids:
        return
    try:
        with connect_database(DB_PATH, read_only=True) as db:
            db.execute("BEGIN")
            for run_id in exact_run_ids:
                require_active_encounter(
                    db,
                    source_family=NMAP_SCAN_RUN,
                    encounter_id=run_id,
                )
    except RetiredEvidenceDependency as exc:
        raise HTTPException(
            status_code=409,
            detail="This scan group contains retired evidence and is unavailable",
        ) from exc
    except EvidenceRetirementError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except sqlite3.Error as exc:
        raise HTTPException(
            status_code=503, detail="Evidence retirement authority is unavailable"
        ) from exc


def _require_active_hunting_groups(*groups: list[dict]) -> None:
    _require_active_hunting_run_ids([
        str(item.get("run_id") or "")
        for group in groups
        for item in group
    ])


def _hunting_retirement_token() -> str:
    try:
        return retirement_cache_token_for_sources(
            DB_PATH, (NMAP_SCAN_RUN, NMAP_IMPORT, DEVICE_COLLECTION),
        )
    except (EvidenceRetirementError, sqlite3.Error) as exc:
        raise HTTPException(
            status_code=503, detail="Evidence retirement authority is unavailable"
        ) from exc


def _require_stable_hunting_retirement_token(
    expected: str, *, operation: str = "Hunt",
) -> None:
    if _hunting_retirement_token() != expected:
        raise HTTPException(
            status_code=409,
            detail=(
                f"Retained evidence changed while {operation} was calculating. "
                "Retry the request."
            ),
        )


def _hunting_group(selected_id: str) -> list[dict]:
    manifests = list_scan_run_plans(limit=5000)
    group = next(
        (
            items
            for items in group_run_manifests(manifests)
            if any(item.get("run_id") == selected_id for item in items)
        ),
        None,
    )
    if group is None:
        raise HTTPException(status_code=404, detail="Scan result was not found")
    _require_completed_source_manifests(group, capability="Hunt")
    if not _hunting_group_is_complete(group):
        raise HTTPException(
            status_code=409,
            detail="This multipart scan does not retain every expected completed chunk",
        )
    _require_active_hunting_groups(group)
    if not all((run_directory(item["run_id"]) / "scan.xml").is_file() for item in group):
        raise HTTPException(
            status_code=409,
            detail="This scan does not retain completed XML for every chunk",
        )
    return group


def _hunting_group_is_complete(group: list[dict]) -> bool:
    if not group:
        return False
    try:
        expected = {int(item.get("chunk_count") or 1) for item in group}
        numbers = [int(item.get("chunk_number") or 1) for item in group]
    except (TypeError, ValueError):
        return False
    return (
        len(expected) == 1
        and expected.pop() == len(group)
        and sorted(numbers) == list(range(1, len(group) + 1))
        and len(set(numbers)) == len(numbers)
    )


def _hunting_scope_tokens(group: list[dict], scopes: dict[str, dict] | None = None) -> tuple[str, ...]:
    first = group[0]
    scope = _shared_run_scope(group, scopes)
    if scope is None and scopes and any(item["run_id"] in scopes for item in group):
        return (f"run:{first.get('run_id')}",)
    prefix = f"scope:{scope['scope_id']}:" if scope else ""
    saved_ids = sorted({
        str(item)
        for manifest in group
        for item in (manifest.get("saved_network_ids") or [])
        if item
    })
    if saved_ids:
        return tuple(f"{prefix}saved:{item}" for item in saved_ids)
    targets = sorted({
        str(item)
        for manifest in group
        for item in (
            (manifest.get("target_selection") or {}).get("manual_targets")
            or manifest.get("targets")
            or (manifest.get("coverage") or {}).get("targets")
            or []
        )
        if item
    })
    return tuple(f"{prefix}target:{item}" for item in targets) or (
        f"run:{first.get('run_id')}",
    )


def _hunting_subnets(group: list[dict]) -> list[str]:
    values = []
    for manifest in group:
        values.extend(
            item.get("cidr")
            for item in (manifest.get("saved_networks") or [])
            if item.get("cidr")
        )
        manual = (
            (manifest.get("target_selection") or {}).get("manual_targets")
            or manifest.get("targets")
            or (manifest.get("coverage") or {}).get("targets")
            or []
        )
        for item in manual:
            raw = str(item or "").strip()
            if "/" not in raw:
                continue
            try:
                network = ipaddress.ip_network(raw, strict=False)
            except ValueError:
                continue
            if network.prefixlen == network.max_prefixlen:
                continue
            values.append(str(network))
    return list(dict.fromkeys(str(item) for item in values if item))


def _latest_hunting_groups(
    manifests: list[dict] | None = None,
) -> list[list[dict]]:
    manifests = list_scan_run_plans(limit=5000) if manifests is None else manifests
    for manifest in manifests:
        manifest["_comparison_xml_available"] = (
            run_directory(manifest["run_id"]) / "scan.xml"
        ).is_file()
    groups = [
        group for group in group_run_manifests(manifests)
        if group_is_comparable(group) and _hunting_group_is_complete(group)
    ]
    def source_order(group):
        description = describe_run_group(group)
        return scan_time(description), description["group_id"]

    groups.sort(key=source_order, reverse=True)
    selected, covered = [], set()
    scopes = retained_nmap_run_scopes(DB_PATH, [item["run_id"] for group in groups for item in group])
    for group in groups:
        tokens = set(_hunting_scope_tokens(group, scopes))
        if tokens and tokens.issubset(covered):
            continue
        selected.append(group)
        covered.update(tokens)
    return selected


_NETWORK_EVIDENCE_CACHE = NetworkEvidenceCache()
_DEVICE_ANALYSIS_CACHE = NetworkEvidenceCache()
_HUNT_VIEW_CACHE = NetworkEvidenceCache(
    max_entry_bytes=64 * 1024 * 1024,
    max_waiters=16,
    wait_timeout_seconds=30,
    max_in_flight=2,
    max_snapshot_workers=2,
)
_HUNT_VIEW_CONTRACT_VERSION = 2
_HUNT_VIEW_MAX_HOSTS = 50_000
_HUNT_VIEW_MAX_FINDINGS = 200_000
_HUNT_VIEW_MAX_CANDIDATES = 200_000


def _prepare_network_evidence_manifests(
    manifests: list[dict], queued_ids: list[str],
) -> list[dict]:
    return [
        with_queue_state(with_host_count(manifest), DB_PATH, queued_ids)
        for manifest in manifests
    ]


def _capture_network_evidence_snapshot():
    return capture_network_evidence_snapshot(
        db_path=DB_PATH,
        config_dir=CONFIG_DIR,
        run_directory=run_directory,
        prepare_manifests=_prepare_network_evidence_manifests,
        select_groups=_latest_hunting_groups,
    )


def _build_latest_network_evidence(groups: list[list[dict]], imports: dict | None = None) -> dict:
    from app.network_map import build_topology
    from app.scoped_hostnames import approved_scoped_names

    analyses, sources, scope_summaries = [], [], []
    scopes = retained_nmap_run_scopes(DB_PATH, [item["run_id"] for group in groups for item in group])
    identities = approved_scoped_names(DB_PATH, for_scans=True) if scopes else {}
    for group in groups:
        description = describe_run_group(group)
        evidence = _comparison_evidence(group, description)
        scope_subnets = _hunting_subnets(group)
        source = {
            **description,
            "comparison_name": _comparison_name(group, description),
            "evidence": evidence,
        }
        analysis = build_hunting_analysis(
            _run_group_analysis_with_overrides(group, scopes=scopes, identities=identities),
            evidence=source,
            subnets=scope_subnets,
        )
        scope_name = (
            description.get("name")
            or description.get("display_name")
            or "Retained Nmap scan"
        )
        scope_label = (
            f"{scope_name} ({', '.join(scope_subnets)})"
            if scope_subnets else str(scope_name)
        )
        analysis["warnings"] = [
            f"{scope_label}: {warning}"
            for warning in analysis.get("warnings") or []
        ]
        analyses.append(analysis)
        sources.extend(evidence.get("sources") or [])
        scope_summaries.append({
            "name": description.get("name"),
            "display_name": description.get("display_name"),
            "completed_at": description.get("completed_at")
            or description.get("created_at"),
            "scheduled": description.get("scheduled"),
            "saved_networks": description.get("saved_networks") or [],
            "manual_targets": description.get("manual_targets") or [],
            "scope": description.get("scope") or {},
            "subnets": scope_subnets,
            "run_ids": description.get("run_ids") or [],
        })
    topology = build_topology()
    result = correlate_hunting_identity(merge_hunting_analyses(
        analyses,
        source={
            "display_name": "Latest network-wide evidence",
            "comparison_name": (
                f"Newest completed evidence from {len(groups)} scan group"
                f"{'s' if len(groups) != 1 else ''}"
            ),
            "scan_count": len(groups),
            "scope_summaries": scope_summaries,
            "evidence": {"label": "Latest network evidence", "sources": sources},
        },
    ), topology, include_configuration_devices=True)
    if imports is not None:
        result["_reach_sources"] = topology_sources(topology, imports)
    return result


def _latest_network_evidence(*, for_report: bool = False) -> dict:
    def build(context: dict) -> dict:
        # The descriptor carries an exact OUI identity. A miss after that identity
        # changes must not reuse the loader's older process-local lookup table.
        reset_oui_database_cache()
        result = _build_latest_network_evidence(context["groups"], context.get("reach_imports"))
        if context.get("source_revision"):
            result["source_revision"] = context["source_revision"]
        return result

    try:
        result = _NETWORK_EVIDENCE_CACHE.get(_capture_network_evidence_snapshot, build)
        if not for_report:
            result.pop("_reach_sources", None)
        return result
    except EvidenceRetirementError as exc:
        raise HTTPException(
            status_code=503,
            detail=f"Current evidence retirement authority is unavailable: {exc}",
        ) from exc
    except NetworkEvidenceSourceChanged as exc:
        raise HTTPException(
            status_code=409,
            detail="Current retained evidence changed while this view was built. Retry the request.",
        ) from exc


def _hunt_digest(value: object) -> str:
    return hashlib.sha256(json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")).hexdigest()


def _focused_hunting_base(run_id: str) -> tuple[dict, list[str]]:
    # Current topology can describe a later occupant of this address.
    group = _hunting_group(run_id)
    description = describe_run_group(group)
    result = correlate_hunting_identity(build_hunting_analysis(
        _run_group_analysis_with_overrides(group),
        evidence={
            **description,
            "comparison_name": _comparison_name(group, description),
            "evidence": _comparison_evidence(group, description),
        },
        subnets=_hunting_subnets(group),
    ), {})
    return result, [str(item.get("run_id") or "") for item in group]


def _hunt_view_inputs(view_id: str) -> dict:
    retirement_token = _hunting_retirement_token()
    if view_id == "network":
        base_snapshot = _capture_network_evidence_snapshot()
        try:
            device_snapshot = capture_device_analysis_snapshot(
                db_path=DB_PATH, config_dir=CONFIG_DIR,
            )
        except DeviceAnalysisSnapshotError as exc:
            device_snapshot = NetworkEvidenceSnapshot(None, {}, str(exc))
        groups = (base_snapshot.context or {}).get("groups") or []
        if base_snapshot.key is None or device_snapshot.key is None or not groups:
            hunting = _latest_network_evidence()
            device_analyses = _latest_device_reachability_evidence()
            base_identity = (
                _hunt_digest({"descriptor": base_snapshot.key, "model": hunting})
                if base_snapshot.key is not None else _hunt_digest(hunting)
            )
            cacheable = base_snapshot.key is not None and device_snapshot.key is not None
        else:
            hunting = None
            device_analyses = None
            base_identity = base_snapshot.key
            cacheable = True
        group_run_ids = [
            str(item.get("run_id") or "")
            for group in groups for item in group if item.get("run_id")
        ]
        model_run_ids = [
            str(run_id)
            for scope in ((hunting or {}).get("source") or {}).get("scope_summaries") or []
            for run_id in scope.get("run_ids") or []
            if run_id
        ]
        run_ids = list(dict.fromkeys([*group_run_ids, *model_run_ids]))
        device_identity = device_snapshot.key or _hunt_digest(device_analyses)
        status = "hunting_network_complete"
    else:
        hunting, run_ids = _focused_hunting_base(view_id)
        device_analyses = _latest_device_reachability_evidence()
        base_identity = _hunt_digest(hunting)
        device_identity = _hunt_digest(device_analyses)
        status = "hunting_scan_complete"
        cacheable = True
    _require_active_hunting_run_ids(run_ids)
    searchsploit = load_retained_searchsploit_candidates(DB_PATH, run_ids)
    if not isinstance(searchsploit, dict):
        searchsploit = {"matches": []}
    saved_networks = list_saved_networks(DB_PATH)
    _require_active_hunting_run_ids(run_ids)
    _require_stable_hunting_retirement_token(retirement_token)
    key_material = {
        "contract": _HUNT_VIEW_CONTRACT_VERSION,
        "view_id": view_id,
        "base_identity": base_identity,
        "retirement_token": retirement_token,
        "searchsploit": _hunt_digest(searchsploit),
        "saved_networks": _hunt_digest(saved_networks),
        "device_analyses": device_identity,
    }
    hunt_revision = _hunt_digest(key_material)
    return {
        "hunt_revision": hunt_revision,
        "stability_token": hunt_revision,
        "cacheable": cacheable,
        "view_id": view_id,
        "status": status,
        "hunting": hunting,
        "run_ids": run_ids,
        "retirement_token": retirement_token,
        "searchsploit": searchsploit,
        "saved_networks": saved_networks,
        "device_analyses": device_analyses,
    }


def _capture_hunt_view_snapshot(view_id: str) -> NetworkEvidenceSnapshot:
    context = _hunt_view_inputs(view_id)
    return NetworkEvidenceSnapshot(
        context["hunt_revision"] if context["cacheable"] else None,
        context,
        None if context["cacheable"] else "exact source reuse is unavailable",
    )


def _build_hunt_view(context: dict) -> dict:
    hunting = context["hunting"] or _latest_network_evidence()
    device_analyses = (
        context["device_analyses"]
        if context["device_analyses"] is not None
        else _latest_device_reachability_evidence()
    )
    host_count = len(hunting.get("hosts") or [])
    finding_count = len(hunting.get("findings") or [])
    candidate_count = sum(
        len(match.get("candidates") or [])
        for match in context["searchsploit"].get("matches") or []
    )
    if (
        host_count > _HUNT_VIEW_MAX_HOSTS
        or finding_count > _HUNT_VIEW_MAX_FINDINGS
        or candidate_count > _HUNT_VIEW_MAX_CANDIDATES
    ):
        raise NetworkEvidenceCacheLimitExceeded(
            "The exact Hunt view is too large for one bounded interactive model"
        )
    result = {
        **hunting,
        "status": context["status"],
        "hunt_revision": context["hunt_revision"],
    }
    result["searchsploit"] = classify_searchsploit_exposure(
        context["searchsploit"],
        hunting=result,
        saved_networks=context["saved_networks"],
        device_analyses=device_analyses,
    )
    return result


def _latest_hunt_view(view_id: str) -> dict:
    try:
        return _HUNT_VIEW_CACHE.get(
            lambda: _capture_hunt_view_snapshot(view_id),
            _build_hunt_view,
        )
    except NetworkEvidenceCacheLimitExceeded as exc:
        message = str(exc)
        status = 413 if "too large" in message else 503
        raise HTTPException(status_code=status, detail=message) from exc
    except NetworkEvidenceSourceChanged as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


def _hunt_projection_error(exc: HuntProjectionError) -> None:
    status = 409 if isinstance(exc, StaleHuntRevisionError) else (
        413 if isinstance(exc, HuntProjectionLimitExceeded) else 422
    )
    raise HTTPException(status_code=status, detail=str(exc)) from exc


@app.get("/api/hunting/network")
def analyze_hunting_network() -> dict:
    return _latest_hunt_view("network")


def _hunt_filters(
    *,
    search: str = "",
    os: str = "",
    scope: str = "",
    subnet: str = "",
    device_type: str = "",
    dataset: str = "",
    protocol: str = "",
    capability: str = "",
    nonstandard: bool = False,
    matched_only: bool = False,
    cve: str = "",
    cve_year: str = "",
    cve_status: str = "",
    exposure: str = "",
) -> HuntFilters:
    return HuntFilters(
        search=search,
        os=os,
        scope=scope,
        subnet=subnet,
        device_type=device_type,
        dataset=dataset,
        protocol=protocol,
        capability=capability,
        nonstandard=nonstandard,
        matched_only=matched_only,
        cve=cve,
        cve_year=cve_year,
        cve_status=cve_status,
        exposure=exposure,
    )


def _scoped_hunt_overview(view_id: str, scope: str) -> dict:
    overview = hunt_overview(_latest_hunt_view(view_id))
    # A navigation target may have no findings. Resolve only its registered
    # name, without adding it to the source's set of populated scopes.
    if scope and not any(item["scope_id"] == scope for item in overview["network_scopes"]):
        with connect_database(DB_PATH, read_only=True) as db:
            record = get_network_scope(DB_PATH, scope, connection=db)
        if record:
            overview["empty_scope"] = {
                "scope_id": scope, "label": record["label"], "active": record["active"],
            }
    return overview


@app.get("/api/hunting/network/overview")
def analyze_hunting_network_overview(scope: str = "") -> dict:
    try:
        return _scoped_hunt_overview("network", scope)
    except HuntProjectionError as exc:
        _hunt_projection_error(exc)


@app.get("/api/hunting/network/page")
def analyze_hunting_network_page(
    revision: str = Query(min_length=64, max_length=64),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    search: str = Query(default="", max_length=200),
    scope: str = Query(default="", max_length=200),
    os: str = Query(default="", max_length=200),
    subnet: str = Query(default="", max_length=200),
    device_type: str = Query(default="", max_length=200),
    dataset: str = Query(default="", max_length=200),
    protocol: str = Query(default="", max_length=20),
    capability: str = Query(default="", max_length=100),
    nonstandard: bool = False,
    matched_only: bool = False,
    cve: str = Query(default="", max_length=40),
    cve_year: str = Query(default="", max_length=4),
    cve_status: str = Query(default="", pattern="^(|with_cve|without_cve)$"),
    exposure: str = Query(default="", max_length=100),
) -> dict:
    try:
        return page_hunt_inventory(
            _latest_hunt_view("network"),
            limit=limit,
            offset=offset,
            expected_revision=revision,
            filters=_hunt_filters(
                search=search, os=os, scope=scope, subnet=subnet, device_type=device_type,
                dataset=dataset, protocol=protocol, capability=capability,
                nonstandard=nonstandard, matched_only=matched_only, cve=cve,
                cve_year=cve_year, cve_status=cve_status, exposure=exposure,
            ),
        )
    except HuntProjectionError as exc:
        _hunt_projection_error(exc)


def _hunt_csv_response(view_id: str, revision: str, filters: HuntFilters) -> Response:
    try:
        body, count = hunt_findings_csv(
            _latest_hunt_view(view_id),
            filters=filters,
            expected_revision=revision,
        )
    except HuntProjectionError as exc:
        _hunt_projection_error(exc)
    return Response(
        body,
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": 'attachment; filename="nct-hunt-findings.csv"',
            "X-NCT-Export-Rows": str(count),
            "X-NCT-Hunt-Revision": revision,
        },
    )


def _hunt_json_response(
    request: Request, view_id: str, revision: str, filters: HuntFilters,
) -> Response:
    try:
        body = compatible_hunt_json(
            _latest_hunt_view(view_id),
            filters=filters,
            expected_revision=revision,
            exported_at=datetime.now(timezone.utc).isoformat(),
            source_url=str(request.url.path) + (
                f"?view={view_id}" if view_id != "network" else ""
            ),
        )
    except HuntProjectionError as exc:
        _hunt_projection_error(exc)
    return Response(
        body,
        media_type="application/json",
        headers={
            "Content-Disposition": 'attachment; filename="nct-hunt.json"',
            "X-NCT-Hunt-Revision": revision,
        },
    )


@app.get("/api/hunting/network/export.csv")
def export_hunting_network_csv(
    revision: str = Query(min_length=64, max_length=64),
    search: str = Query(default="", max_length=200),
    scope: str = Query(default="", max_length=200),
    os: str = Query(default="", max_length=200),
    subnet: str = Query(default="", max_length=200),
    device_type: str = Query(default="", max_length=200),
    dataset: str = Query(default="", max_length=200),
    protocol: str = Query(default="", max_length=20),
    capability: str = Query(default="", max_length=100),
    nonstandard: bool = False,
    matched_only: bool = False,
    cve: str = Query(default="", max_length=40),
    cve_year: str = Query(default="", max_length=4),
    cve_status: str = Query(default="", pattern="^(|with_cve|without_cve)$"),
    exposure: str = Query(default="", max_length=100),
) -> Response:
    return _hunt_csv_response("network", revision, _hunt_filters(
        search=search, os=os, scope=scope, subnet=subnet, device_type=device_type,
        dataset=dataset, protocol=protocol, capability=capability,
        nonstandard=nonstandard, matched_only=matched_only, cve=cve,
        cve_year=cve_year, cve_status=cve_status, exposure=exposure,
    ))


@app.get("/api/hunting/network/export.json")
def export_hunting_network_json(
    request: Request,
    revision: str = Query(min_length=64, max_length=64),
    search: str = Query(default="", max_length=200),
    scope: str = Query(default="", max_length=200),
    os: str = Query(default="", max_length=200),
    subnet: str = Query(default="", max_length=200),
    device_type: str = Query(default="", max_length=200),
    dataset: str = Query(default="", max_length=200),
    protocol: str = Query(default="", max_length=20),
    capability: str = Query(default="", max_length=100),
    nonstandard: bool = False,
    matched_only: bool = False,
    cve: str = Query(default="", max_length=40),
    cve_year: str = Query(default="", max_length=4),
    cve_status: str = Query(default="", pattern="^(|with_cve|without_cve)$"),
    exposure: str = Query(default="", max_length=100),
) -> Response:
    return _hunt_json_response(request, "network", revision, _hunt_filters(
        search=search, os=os, scope=scope, subnet=subnet, device_type=device_type,
        dataset=dataset, protocol=protocol, capability=capability,
        nonstandard=nonstandard, matched_only=matched_only, cve=cve,
        cve_year=cve_year, cve_status=cve_status, exposure=exposure,
    ))


@app.get("/api/hunting/passive-context")
def analyze_hunting_passive_context(
    import_id: str = Query(min_length=1, max_length=200),
    passive_scope: str | None = Query(default=None, min_length=1, max_length=100),
    passive_ip: str | None = Query(default=None, min_length=1, max_length=64),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> dict:
    """Return one separately selected retained Arkime source for Hunt review."""
    try:
        return build_hunt_arkime_context(
            DB_PATH, import_id, limit=limit, offset=offset,
            passive_scope=passive_scope, passive_ip=passive_ip,
        )
    except RetiredEvidenceDependency as exc:
        raise HTTPException(
            status_code=409,
            detail="This Arkime source was retired and is unavailable in Hunt",
        ) from exc
    except EvidenceRetirementError as exc:
        raise HTTPException(
            status_code=503, detail="Evidence retirement authority is unavailable"
        ) from exc
    except (KeyError, ArkimeAnalyticsError) as exc:
        raise _arkime_error(exc) from exc


@app.get("/api/analysis/network")
def analyze_current_network() -> dict:
    """Return the newest retained evidence as one host/device inventory."""
    return {
        **_latest_network_evidence(),
        "status": "analysis_network_complete",
    }


def _current_network_revision_conflict(
    exc: (
        NetworkEvidenceUnavailableError
        | StaleNetworkEvidenceError
        | NetworkEvidenceSourceChanged
    ),
) -> None:
    raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.get("/api/analysis/passive-inventory")
def passive_inventory_page(
    scope_id: str = Query(default="", max_length=200),
    address: str = Query(default="", max_length=64),
    view: Literal["inventory", "scan_only", "compare", "ports", "groups", "peers"] = "inventory",
    direction: Literal["", "to", "from", "both"] = "",
    transport: str = Query(default="", max_length=32),
    port: int | None = Query(default=None, ge=0, le=65535),
    group: str = Query(default="", max_length=20),
    basis: Literal["range", "ownership"] = "range",
    search: str = Query(default="", max_length=64),
    revision: str = Query(default="", max_length=64),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> dict:
    try:
        return passive_inventory(DB_PATH, scope_id=scope_id, address=address, search=search,
                                 view=view, direction=direction, transport=transport, port=port, group=group, basis=basis,
                                 revision=revision, limit=limit, offset=offset)
    except (KeyError, ArkimeEvidenceError) as exc:
        raise _arkime_error(exc) from exc
    except (EvidenceRetirementError, sqlite3.Error) as exc:
        raise HTTPException(status_code=503, detail="Passive inventory is unavailable. Check evidence storage.") from exc


class InventorySubject(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    scope_id: str = Field(min_length=1, max_length=200)
    ip: str = Field(min_length=1, max_length=45)
    token: str = Field(pattern="^[a-f0-9]{64}$")


class InventoryDecision(InventorySubject):
    action: Literal["approve", "withdraw", "hold", "verify"]
    name: str = Field(default="", max_length=128)


class InventoryIdentity(InventorySubject):
    compare: str | None = Field(default=None, pattern="^[a-f0-9]{64}$")


@app.post("/api/analysis/network/identity")
def inventory_device_identity(subject: InventoryIdentity, request: Request):
    if not auth_enabled() or request.url.scheme != "https":
        raise HTTPException(403, "Sign in as an analyst over HTTPS to review device identity.")
    require_saved_analysis_operator(request)
    try:
        result = inventory_review.device_evidence(
            DB_PATH, CONFIG_DIR, _latest_network_evidence(), lambda: _capture_network_evidence_snapshot().key,
            **subject.model_dump(),
        )
        return JSONResponse(result, headers={"Cache-Control": "no-store"})
    except inventory_review.ReviewConflict as exc:
        raise HTTPException(409, str(exc)) from exc
    except (NetworkEvidenceUnavailableError, StaleNetworkEvidenceError, NetworkEvidenceSourceChanged) as exc:
        _current_network_revision_conflict(exc)
    except (sqlite3.Error, EvidenceRetirementError, ValueError, OSError, KeyError, TypeError) as exc:
        raise HTTPException(503, "Device identity unavailable. Check evidence storage.") from exc


@app.post("/api/analysis/network/review")
def review_inventory_host(change: InventoryDecision, request: Request) -> dict:
    if not auth_enabled():
        raise HTTPException(403, "Sign in as an analyst or administrator to review inventory.")
    actor = require_saved_analysis_operator(request)
    try:
        return inventory_review.record(
            DB_PATH, _latest_network_evidence(), lambda: _capture_network_evidence_snapshot().key,
            actor=actor, **change.model_dump(),
        )
    except inventory_review.ReviewConflict as exc:
        raise HTTPException(409, str(exc)) from exc
    except (sqlite3.Error, EvidenceRetirementError, ValueError) as exc:
        raise HTTPException(503, "Review unavailable. Refresh and check evidence storage.") from exc


@app.get("/api/analysis/network/page")
def analyze_current_network_page(
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    search: str = Query(default="", max_length=200),
    subnet: str = Query(default="", max_length=200),
    scope: str = Query(default="", max_length=200),
    sort: str = Query(default="ip"),
    revision: str | None = Query(default=None, min_length=64, max_length=64),
    reviews: bool = Query(default=False),
    request: Request = None,
) -> dict:
    """Return one exact-source page of the current host/device inventory."""
    if sort not in NETWORK_INVENTORY_SORTS:
        raise HTTPException(status_code=422, detail="Unsupported inventory sort")
    try:
        model = _latest_network_evidence()
        page = {
            **page_network_inventory(
                model,
                limit=limit,
                offset=offset,
                search=search,
                subnet=subnet,
                scope=scope,
                sort=sort,
                expected_revision=revision,
            ),
            "status": "analysis_network_page_complete",
        }
        if reviews is True:
            try:
                analyst = getattr(request.state, "analyst", None) if request else None
                include_mass = bool(analyst and analyst.get("role") in {"admin", "analyst"}
                                    and request.url.scheme == "https" and auth_enabled())
                inventory_review.annotate_page(DB_PATH, model, page, include_mass=include_mass)
            except (sqlite3.Error, EvidenceRetirementError, ValueError):
                for host in page["hosts"]:
                    host.pop("inventory_review", None)
                page["review_unavailable"] = True
        return page
    except (
        NetworkEvidenceUnavailableError,
        StaleNetworkEvidenceError,
        NetworkEvidenceSourceChanged,
    ) as exc:
        _current_network_revision_conflict(exc)


@app.get("/api/analysis/network/outliers")
def analyze_current_network_outliers(
    threshold: int = Query(default=20, ge=1, le=50),
    subnet: str = Query(default="", max_length=200),
    scope: str = Query(default="", max_length=200),
    revision: str | None = Query(default=None, min_length=64, max_length=64),
) -> dict:
    """Calculate LFA from the complete exact-source filtered network model."""
    try:
        return network_inventory_outliers(
            _latest_network_evidence(),
            threshold=threshold,
            subnet=subnet,
            scope=scope,
            expected_revision=revision,
        )
    except (
        NetworkEvidenceUnavailableError,
        StaleNetworkEvidenceError,
        NetworkEvidenceSourceChanged,
    ) as exc:
        _current_network_revision_conflict(exc)


@app.get("/api/analysis/network/ips")
def analyze_current_network_ips(
    search: str = Query(default="", max_length=200),
    subnet: str = Query(default="", max_length=200),
    scope: str = Query(default="", max_length=200),
    revision: str | None = Query(default=None, min_length=64, max_length=64),
) -> dict:
    """Return every IP matching the current filters, independent of visible page."""
    try:
        return filtered_network_inventory_ips(
            _latest_network_evidence(),
            search=search,
            subnet=subnet,
            scope=scope,
            expected_revision=revision,
        )
    except (
        NetworkEvidenceUnavailableError,
        StaleNetworkEvidenceError,
        NetworkEvidenceSourceChanged,
    ) as exc:
        _current_network_revision_conflict(exc)


@app.get("/api/analysis/network/endpoints.csv")
def export_current_network_endpoints(
    search: str = Query(default="", max_length=200),
    subnet: str = Query(default="", max_length=200),
    scope: str = Query(default="", max_length=200),
    revision: str | None = Query(default=None, min_length=64, max_length=64),
) -> StreamingResponse:
    try:
        rows = filtered_network_inventory_endpoints(
            _latest_network_evidence(), search=search, subnet=subnet, scope=scope,
            expected_revision=revision,
        )
    except (NetworkEvidenceUnavailableError, StaleNetworkEvidenceError, NetworkEvidenceSourceChanged) as exc:
        _current_network_revision_conflict(exc)
    return csv_download(
        rows_to_csv(rows, ("ip", "hostname", "scope_id", "scope_label", "hostname_review")),
        "NCT-host-inventory.csv",
    )


@app.get("/api/hostnames/identities")
@app.get("/api/analysis/host-identities")
def retained_host_identities() -> dict:
    identities = list_host_identities(DB_PATH)
    return {"count": len(identities), "identities": identities}


@app.get("/api/hostnames")
def hostname_workspace() -> dict:
    try:
        return build_hostname_workspace(DB_PATH)
    except EvidenceRetirementError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@app.get("/api/hostnames/inventory")
def scoped_hostname_inventory(
    request: Request,
    scope_id: str | None = Query(default=None, min_length=1, max_length=200),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    search: str = Query(default="", max_length=200),
    filter: Literal["all", "unnamed", "conflict"] = "all",
    revision: str | None = Query(default=None, pattern=r"^[a-f0-9]{64}$"),
) -> dict:
    from app.collection_safety_setup import collection_safety_status_on_connection
    from app.scoped_hostname_inventory import page_scoped_hostnames

    if scope_id is None:
        analyst = request.state.analyst or {}
        with connect_database(DB_PATH, read_only=True) as db:
            reviewed_scope = collection_safety_status_on_connection(db)["scope"]
        return {
            "scopes": list_network_scopes(DB_PATH),
            "preferred_scope": reviewed_scope["scope_id"] if reviewed_scope and reviewed_scope["active"] else None,
            "can_name": not auth_enabled() or analyst.get("role") in {"analyst", "admin"},
        }
    try:
        return page_scoped_hostnames(
            DB_PATH, scope_id, limit=limit, offset=offset, search=search, filter=filter, expected_revision=revision,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Network Scope is unavailable.") from exc
    except (ValueError, EvidenceRetirementError, sqlite3.Error) as exc:
        raise _scoped_hostname_error(exc) from exc


@app.get("/api/hostnames/inventory/{ip}")
def scoped_hostname_endpoint(
    ip: str, scope_id: str = Query(min_length=1, max_length=200), offset: int = Query(default=0, ge=0),
) -> dict:
    from app.scoped_hostnames import review_manual_hostname

    try:
        return review_manual_hostname(DB_PATH, scope_id, ip, offset=offset)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="This IP has no available retained evidence in the selected scope.") from exc
    except (ValueError, EvidenceRetirementError, sqlite3.Error) as exc:
        raise _scoped_hostname_error(exc) from exc


@app.post("/api/hostnames/inventory/{ip}")
def save_scoped_hostname_endpoint(request: Request, ip: str, body: ManualScopedHostnameRequest) -> dict:
    from app.scoped_hostnames import record_manual_hostname

    actor = require_passive_importer(request)
    try:
        return record_manual_hostname(
            DB_PATH, ip=ip, actor=actor, session_token=request.cookies.get(SESSION_COOKIE), **body.model_dump(),
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="This IP has no available retained evidence in the selected scope.") from exc
    except (EvidenceMaintenanceBlocked, EvidenceRetirementError, PermissionError, ValueError, sqlite3.Error) as exc:
        raise _scoped_hostname_error(exc) from exc


@app.get('/api/hostnames/scope-rules')
def hostname_scope_rules() -> dict:
    from app.scoped_hostnames import list_scope_rules

    return {'rules': list_scope_rules(DB_PATH)}


@app.get('/api/nmap-observations/{observation_id}/raw')
def download_retained_nmap_observation(observation_id: str) -> FileResponse:
    from app.scoped_hostnames import retained_nmap_observation_file

    try:
        path, filename = retained_nmap_observation_file(DB_PATH, observation_id)
    except (KeyError, FileNotFoundError, RetiredEvidenceDependency):
        raise HTTPException(status_code=404, detail='Retained Nmap observation is unavailable.') from None
    except EvidenceRetirementError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return FileResponse(path, filename=filename, media_type='application/xml')


def _scoped_hostname_error(exc: Exception) -> HTTPException:
    from app.foundation_evidence import FoundationEvidenceConflict
    from app.scoped_hostnames import ScopedHostnameConflict, ScopedHostnamePermissionError

    if isinstance(exc, ScopedHostnamePermissionError):
        return HTTPException(status_code=403, detail=str(exc))
    if isinstance(exc, (KeyError, RetiredEvidenceDependency)):
        return HTTPException(status_code=404, detail='The saved DNS answer is unavailable.')
    if isinstance(exc, (EvidenceMaintenanceBlocked, FoundationEvidenceConflict, ScopedHostnameConflict)):
        return HTTPException(status_code=409, detail=str(exc))
    if isinstance(exc, EvidenceRetirementError):
        return HTTPException(status_code=503, detail=str(exc))
    if isinstance(exc, sqlite3.Error):
        return HTTPException(status_code=503, detail='Scoped hostname review is temporarily unavailable.')
    return HTTPException(status_code=422, detail=str(exc))


@app.put('/api/hostnames/scope-rules')
def put_hostname_scope_rule(request: Request, body: HostnameScopeRuleRequest) -> dict:
    from app.scoped_hostnames import save_scope_rule

    actor = require_network_scope_admin(request)
    try:
        return save_scope_rule(DB_PATH, actor=actor, session_token=request.cookies.get(SESSION_COOKIE), **body.model_dump())
    except (EvidenceMaintenanceBlocked, PermissionError, ValueError, sqlite3.Error) as exc:
        raise _scoped_hostname_error(exc) from exc


@app.post('/api/hostnames/network-evidence', status_code=201)
async def upload_hostname_network_evidence(
    request: Request,
    file: Annotated[UploadFile, File()],
    saved_network_id: Annotated[str, Form(min_length=1, max_length=200)],
    association_id: Annotated[str, Form(min_length=1, max_length=200)],
    cidr: Annotated[str, Form(min_length=1, max_length=32)],
    reviewed: Annotated[bool, Form()],
) -> dict:
    from starlette.concurrency import run_in_threadpool
    from app.hostname_imports import MAX_HOSTNAME_NETWORK_EXPORT_BYTES
    from app.hostname_network_evidence import retain_network_export

    actor = require_network_scope_admin(request)
    if not reviewed or Path(file.filename or '').suffix.lower() != '.csv':
        raise HTTPException(status_code=422, detail='Review the source and segment, then choose an original CSV export.')
    content = await file.read(MAX_HOSTNAME_NETWORK_EXPORT_BYTES + 1)
    try:
        return await run_in_threadpool(
            retain_network_export, DB_PATH, content, filename=file.filename, saved_network_id=saved_network_id,
            expected_association_id=association_id, expected_cidr=cidr, actor=actor,
            session_token=request.cookies.get(SESSION_COOKIE),
        )
    except (EvidenceMaintenanceBlocked, EvidenceRetirementError, PermissionError, ValueError, sqlite3.Error) as exc:
        raise _scoped_hostname_error(exc) from exc


class VyosLeaseGroup(BaseModel):
    pool: str = Field(min_length=1, max_length=200)
    segment: str = Field(min_length=1, max_length=200)
    saved_network_id: str = Field(min_length=1, max_length=200)
    association_id: str = Field(min_length=1, max_length=200)
    cidr: str = Field(min_length=1, max_length=32)
    scope_version: int = Field(ge=1)
    expected_binding_id: str = Field(default="", max_length=32)
    direct: bool = False


class VyosLeaseReview(BaseModel):
    groups: list[VyosLeaseGroup] = Field(max_length=5000)
    reviewed: bool
    reason: str = Field(default="", max_length=500)

    def confirmed_groups(self) -> list[dict]:
        if not self.reviewed:
            raise ValueError("Confirm the authority, segments, scope and source clock before saving.")
        return [group.model_dump() for group in self.groups]


@app.post('/api/hostnames/vyos-leases/preview')
async def preview_vyos_lease_upload(
    request: Request, file: Annotated[UploadFile, File()],
    utc_offset: Annotated[str, Form(max_length=6)] = "",
    captured_at: Annotated[str, Form(max_length=40)] = "",
    source_format: Annotated[Literal["vyos-ipv4-leases-v1", "vyos-ipv4-arp-v1"], Form()] = "vyos-ipv4-leases-v1",
) -> dict:
    from starlette.concurrency import run_in_threadpool
    from app.hostname_imports import MAX_HOSTNAME_NETWORK_EXPORT_BYTES
    from app.vyos_lease_evidence import preview_vyos_table

    require_network_scope_admin(request)
    try:
        content = await file.read(MAX_HOSTNAME_NETWORK_EXPORT_BYTES + 1)
        return await run_in_threadpool(preview_vyos_table, content, source_format=source_format,
                                       utc_offset=utc_offset, captured_at=captured_at)
    except ValueError as exc:
        raise _scoped_hostname_error(exc) from exc


@app.post('/api/hostnames/vyos-leases', status_code=201)
async def upload_vyos_lease_table(
    request: Request, file: Annotated[UploadFile, File()],
    authority: Annotated[str, Form(max_length=200)],
    preview_sha256: Annotated[str, Form(pattern=r"[a-f0-9]{64}")],
    review: Annotated[str, Form(max_length=2_000_000)],
    utc_offset: Annotated[str, Form(max_length=6)] = "",
    captured_at: Annotated[str, Form(max_length=40)] = "",
    source_format: Annotated[Literal["vyos-ipv4-leases-v1", "vyos-ipv4-arp-v1"], Form()] = "vyos-ipv4-leases-v1",
) -> dict:
    from starlette.concurrency import run_in_threadpool
    from app.hostname_imports import MAX_HOSTNAME_NETWORK_EXPORT_BYTES
    from app.vyos_lease_evidence import save_vyos_leases

    actor = require_network_scope_admin(request)
    try:
        groups = VyosLeaseReview.model_validate_json(review).confirmed_groups()
        content = await file.read(MAX_HOSTNAME_NETWORK_EXPORT_BYTES + 1)
        return await run_in_threadpool(
            save_vyos_leases, DB_PATH, content, filename=file.filename or "vyos-leases.txt",
            authority=authority, utc_offset=utc_offset, captured_at=captured_at, preview_sha256=preview_sha256,
            groups=groups, actor=actor, session_token=request.cookies.get(SESSION_COOKIE), source_format=source_format,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="The saved VyOS original is retired or unavailable.") from exc
    except (EvidenceMaintenanceBlocked, EvidenceRetirementError, PermissionError, ValueError, OSError, sqlite3.Error) as exc:
        raise _scoped_hostname_error(exc) from exc


@app.get('/api/hostnames/vyos-leases/{evidence_id}')
def get_vyos_leases(evidence_id: str) -> dict:
    from app.vyos_lease_evidence import retained_vyos_leases

    try:
        return retained_vyos_leases(DB_PATH, evidence_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="The saved VyOS original is retired or unavailable.") from exc
    except (EvidenceRetirementError, sqlite3.Error) as exc:
        raise _scoped_hostname_error(exc) from exc


@app.put('/api/hostnames/vyos-leases/{evidence_id}')
def put_vyos_lease_groups(request: Request, evidence_id: str, body: VyosLeaseReview) -> dict:
    from app.vyos_lease_evidence import correct_vyos_groups

    actor = require_network_scope_admin(request)
    try:
        return correct_vyos_groups(DB_PATH, evidence_id, body.confirmed_groups(), actor=actor, reason=body.reason,
                                   session_token=request.cookies.get(SESSION_COOKIE))
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="The saved VyOS original is retired or unavailable.") from exc
    except (EvidenceMaintenanceBlocked, EvidenceRetirementError, PermissionError, ValueError, sqlite3.Error) as exc:
        raise _scoped_hostname_error(exc) from exc


@app.get('/api/hostnames/vyos-leases/{evidence_id}/lines/{ordinal}', response_class=PlainTextResponse)
def get_vyos_lease_line(evidence_id: str, ordinal: int) -> str:
    from app.vyos_lease_evidence import retained_vyos_line

    try:
        return retained_vyos_line(DB_PATH, evidence_id, ordinal)
    except (KeyError, OSError) as exc:
        raise HTTPException(status_code=404, detail="The saved VyOS line is retired or unavailable.") from exc
    except (EvidenceRetirementError, sqlite3.Error) as exc:
        raise _scoped_hostname_error(exc) from exc


@app.get('/api/hostnames/scoped-review/{evidence_id}/{answer_index}')
def get_scoped_hostname_review(evidence_id: str, answer_index: int) -> dict:
    from app.scoped_hostnames import review_scoped_hostname

    try:
        return review_scoped_hostname(DB_PATH, evidence_id, answer_index)
    except (EvidenceRetirementError, KeyError, ValueError, sqlite3.Error) as exc:
        raise _scoped_hostname_error(exc) from exc


@app.get('/api/hostnames/vyos-leases/{evidence_id}/lines/{ordinal}/dns-match')
def get_short_hostname_dns_match(evidence_id: str, ordinal: int) -> dict:
    from app.short_hostname_review import review_short_hostname

    try:
        return review_short_hostname(DB_PATH, evidence_id, ordinal)
    except (EvidenceRetirementError, KeyError, ValueError, sqlite3.Error) as exc:
        raise _scoped_hostname_error(exc) from exc


@app.get('/api/hostnames/scoped-decisions')
def get_scoped_hostname_decisions(
    ip: str = Query(default='', max_length=64),
    decision: str = Query(default='', max_length=32),
    offset: int = Query(default=0, ge=0),
    revision: str | None = Query(default=None, pattern=r"^[a-f0-9]{64}$"),
) -> dict:
    from app.scoped_hostnames import scoped_hostname_history

    try:
        return scoped_hostname_history(DB_PATH, ip=ip, decision_id=decision, offset=offset, expected_revision=revision)
    except (ValueError, EvidenceRetirementError, sqlite3.Error) as exc:
        raise _scoped_hostname_error(exc) from exc


@app.post('/api/hostnames/scoped-review/{evidence_id}/{answer_index}')
def post_scoped_hostname_review(
    request: Request, evidence_id: str, answer_index: int, body: ScopedHostnameDecisionRequest,
) -> dict:
    from app.scoped_hostnames import record_hostname_decision

    actor = require_passive_importer(request)
    try:
        return record_hostname_decision(
            DB_PATH, evidence_id=evidence_id, answer_index=answer_index, actor=actor,
            session_token=request.cookies.get(SESSION_COOKIE), **body.model_dump(),
        )
    except (EvidenceMaintenanceBlocked, EvidenceRetirementError, KeyError, PermissionError, ValueError, sqlite3.Error) as exc:
        raise _scoped_hostname_error(exc) from exc


@app.post("/api/hostnames/select")
def select_hostname(request: Request, body: HostnameSelectionRequest) -> dict:
    workspace = build_hostname_workspace(DB_PATH)
    if body.source != "operator_input":
        row = next((item for item in workspace["rows"] if item["ip"] == body.ip), None)
        candidates = (row or {}).get("candidates", {}).get(body.source, [])
        if not any(
            item.get("hostname", "").casefold() == body.hostname.casefold()
            for item in candidates
        ):
            raise HTTPException(
                status_code=422,
                detail="That hostname is not present in the retained source evidence",
            )
    analyst = getattr(request.state, "analyst", None) or {}
    actor = analyst.get("username") or "local operator"
    try:
        return select_host_identity(
            DB_PATH,
            ip=body.ip,
            hostname=body.hostname,
            selection_source=body.source,
            imported_by=actor,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/api/hostnames/select-source")
def select_hostname_source(request: Request, body: HostnameBulkSelectionRequest) -> dict:
    try:
        with connect_database(DB_PATH, read_only=True) as db:
            db.execute("BEGIN")
            before = hostname_input_state(db, DB_PATH.parent)
    except (EvidenceRetirementError, OSError, sqlite3.Error) as exc:
        raise HTTPException(status_code=503, detail="Cannot verify hostname sources.") from exc
    workspace = build_hostname_workspace(DB_PATH)
    if body.revision != workspace["source_revisions"][body.source]:
        raise HTTPException(status_code=409, detail="Names or evidence changed. Refresh retained evidence and review again.")
    selections = [
        {
            "ip": row["ip"],
            "hostname": row["candidates"][body.source][0]["hostname"],
            "expected_version": row.get("selection_version"),
            "source": body.source,
        }
        for row in workspace["rows"]
        if row["candidates"].get(body.source) and body.source not in row["review_sources"]
    ]
    analyst = getattr(request.state, "analyst", None) or {}
    actor = analyst.get("username") or "local operator"
    try:
        result = select_host_identities(
            DB_PATH, selections, imported_by=actor,
            sources_current=lambda db: hostname_input_state(db, DB_PATH.parent) == before,
        )
        return {**result, "review_count": workspace["review_counts"].get(body.source, 0)}
    except (EvidenceRetirementError, OSError, sqlite3.Error) as exc:
        raise HTTPException(status_code=503, detail="Cannot verify hostname sources.") from exc
    except HostnameSelectionConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/api/hostnames/import")
@app.post("/api/analysis/host-identities/import")
async def upload_host_identities(
    request: Request, file: Annotated[UploadFile, File()]
) -> dict:
    filename = safe_name(file.filename or "hostnames.txt", "hostnames.txt")
    if Path(filename).suffix.casefold() not in {".csv", ".txt"}:
        raise HTTPException(
            status_code=422, detail="Upload a .csv or .txt host identity file"
        )
    content = await file.read(5 * 1024 * 1024 + 1)
    if not content:
        raise HTTPException(status_code=422, detail="The uploaded file is empty")
    if len(content) > 5 * 1024 * 1024:
        raise HTTPException(
            status_code=413, detail="The host identity file exceeds the 5 MB limit"
        )
    analyst = getattr(request.state, "analyst", None) or {}
    actor = analyst.get("username") or "local operator"
    try:
        return import_host_identities(
            DB_PATH, content, filename=filename, imported_by=actor
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/api/hostnames/evidence/import")
async def upload_hostname_server_evidence(
    request: Request,
    file: Annotated[UploadFile, File()],
    accountability: Annotated[UploadFile | None, File()] = None,
) -> dict:
    filename = safe_name(file.filename or "hostname-evidence.txt", "hostname-evidence.txt")
    if Path(filename).suffix.casefold() not in {".csv", ".txt", ".log"}:
        raise HTTPException(
            status_code=422,
            detail="Upload a .csv, .txt, or .log DHCP/DNS evidence file",
        )
    content = await file.read(MAX_HOSTNAME_EVIDENCE_BYTES + 1)
    if not content:
        raise HTTPException(status_code=422, detail="The hostname evidence file is empty")
    if len(content) > MAX_HOSTNAME_EVIDENCE_BYTES:
        raise HTTPException(
            status_code=413, detail="The hostname evidence file exceeds the 50 MB limit"
        )
    pcap_content = None
    pcap_filename = None
    if accountability and accountability.filename:
        pcap_filename = safe_name(
            accountability.filename, "hostname-collection-accountability.pcap"
        )
        if Path(pcap_filename).suffix.casefold() not in {".pcap", ".pcapng"}:
            raise HTTPException(
                status_code=422,
                detail="The optional accountability capture must be a .pcap or .pcapng file",
            )
        pcap_content = await accountability.read(100 * 1024 * 1024 + 1)
        if not pcap_content:
            raise HTTPException(status_code=422, detail="The accountability capture is empty")
        if len(pcap_content) > 100 * 1024 * 1024:
            raise HTTPException(
                status_code=413, detail="The accountability capture exceeds the 100 MB limit"
            )
    analyst = getattr(request.state, "analyst", None) or {}
    actor = analyst.get("username") or "local operator"
    try:
        return store_hostname_evidence(
            HOSTNAME_EVIDENCE_DIR,
            content,
            filename=filename,
            imported_by=actor,
            accountability_pcap=pcap_content,
            accountability_filename=pcap_filename,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.get("/api/hostnames/arkime-dns")
def retained_arkime_dns(
    scope_id: str = Query(min_length=1, max_length=200),
    evidence_id: str | None = Query(default=None, pattern=r"^[a-f0-9]{32}$"),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> dict:
    if get_network_scope(DB_PATH, scope_id) is None:
        raise HTTPException(status_code=404, detail="Network Scope not found")
    try:
        records = list_hostname_evidence(
            HOSTNAME_EVIDENCE_DIR, db_path=DB_PATH, arkime_scope_id=scope_id, evidence_id=evidence_id,
        )
    except EvidenceRetirementError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    records.sort(key=lambda record: (record.get("observed_at") or "", record["evidence_id"]), reverse=True)
    return {"records": records[offset:offset + limit], "has_more": offset + limit < len(records)}


@app.post("/api/hostnames/arkime-dns", status_code=201)
async def upload_arkime_dns(
    request: Request, file: Annotated[UploadFile, File()], scope_id: Annotated[str, Form(max_length=200)],
) -> dict:
    actor = require_passive_importer(request)
    filename = safe_name(file.filename or "arkime-session.json", "arkime-session.json")
    if Path(filename).suffix.casefold() != ".json":
        raise HTTPException(status_code=422, detail="Choose one Arkime session detail .json file")
    content = await file.read(MAX_ARKIME_DNS_BYTES + 1)
    if len(content) > MAX_ARKIME_DNS_BYTES:
        raise HTTPException(status_code=413, detail="Arkime session detail exceeds the 1 MB limit")
    try:
        with evidence_mutation(DB_PATH), connect_database(DB_PATH) as db:
            db.execute("BEGIN IMMEDIATE")
            scope = get_network_scope(DB_PATH, scope_id, connection=db)
            if not scope or not scope["active"]:
                raise HTTPException(status_code=422, detail="Choose an active Network Scope for this saved session")
            return store_hostname_evidence(HOSTNAME_EVIDENCE_DIR, content, filename=filename,
                                           imported_by=actor, arkime_scope=scope)
    except EvidenceMaintenanceBlocked as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.get("/api/hostnames/evidence/{evidence_id}/file")
def download_hostname_server_evidence(evidence_id: str) -> FileResponse:
    try:
        item = hostname_evidence_file(
            HOSTNAME_EVIDENCE_DIR, evidence_id, db_path=DB_PATH,
        )
    except EvidenceRetirementError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    if item is None:
        raise HTTPException(status_code=404, detail="Hostname evidence file not found")
    path, filename = item
    return FileResponse(path, filename=filename, media_type="application/octet-stream")


@app.get("/api/hostnames/evidence/{evidence_id}/accountability")
def download_hostname_accountability(evidence_id: str) -> FileResponse:
    try:
        item = hostname_accountability_file(
            HOSTNAME_EVIDENCE_DIR, evidence_id, db_path=DB_PATH,
        )
    except EvidenceRetirementError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    if item is None:
        raise HTTPException(status_code=404, detail="Accountability capture not found")
    path, filename = item
    return FileResponse(path, filename=filename, media_type="application/vnd.tcpdump.pcap")


@app.get("/api/analysis/network-changes")
def analyze_current_network_changes(
    limit: int = Query(default=5, ge=1, le=10),
    offset: int = Query(default=0, ge=0),
    revision: str | None = Query(default=None, max_length=64),
) -> dict:
    """Compare prepared saved results without parsing or publishing on read."""
    retirement_token = _hunting_retirement_token()
    try:
        metadata = list_prepared_scan_group_metadata(DB_PATH)
    except RetainedScanAnalysisUnavailable as exc:
        raise HTTPException(
            status_code=422, detail={"code": exc.code, "message": str(exc)},
        ) from exc
    by_scope: dict[tuple[str, ...], list[dict]] = {}
    current_scopes = retained_nmap_run_scopes(
        DB_PATH, [run["run_id"] for item in metadata for run in item["manifests"]],
    )
    for item in metadata:
        by_scope.setdefault(_hunting_scope_tokens(item["manifests"], current_scopes), []).append(item)
    ordered_scopes = sorted(
        by_scope.items(),
        key=lambda entry: (
            scan_time(entry[1][0]["group"]),
            entry[0],
        ),
        reverse=True,
    )
    selection_revision = hashlib.sha256(json.dumps([
        {
            "scope": list(scope_key),
            "groups": [
                {
                    "group_id": item["group"].get("group_id"),
                    "completed_at": item["group"].get("completed_at"),
                    "created_at": item["group"].get("created_at"),
                }
                for item in scope_groups[:2]
            ],
        }
        for scope_key, scope_groups in ordered_scopes
    ], sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    if offset > 0 and revision is None:
        raise HTTPException(
            status_code=409,
            detail={
                "code": "selection_revision_required",
                "message": "Saved scan history pages must stay tied to one selection. Build the network change view again before loading more scopes.",
            },
        )
    if revision is not None and revision != selection_revision:
        raise HTTPException(
            status_code=409,
            detail={
                "code": "selection_changed",
                "message": "Saved scan history changed. Build the network change view again before loading more scopes.",
            },
        )
    total_scopes = len(ordered_scopes)
    selected_scopes = ordered_scopes[offset:offset + limit]

    summary_keys = (
        "hosts_added", "hosts_removed", "hosts_not_assessed", "hosts_changed", "ports_added",
        "ports_removed", "ports_not_assessed", "ports_unchanged", "port_state_changes",
        "identity_changes", "route_changes", "routes_not_assessed",
    )
    aggregate = {key: 0 for key in summary_keys}
    scopes = []
    unavailable = []
    for _scope_key, scope_groups in selected_scopes:
        try:
            after_item = load_prepared_scan_group(
                DB_PATH, DATA_DIR, scope_groups[0]["selection_run_id"],
            )
        except (KeyError, RetainedScanAnalysisUnavailable) as exc:
            unavailable.append({
                "run_id": scope_groups[0]["selection_run_id"], "reason": str(exc),
            })
            continue
        after_group = after_item["manifests"]
        after_description = after_item["group"]
        scope_item = {
            "network_scope": _shared_run_scope(after_group, current_scopes),
            "scope": after_description.get("scope") or {},
            "saved_networks": after_description.get("saved_networks") or [],
            "current": {
                **after_description,
                "comparison_name": _comparison_name(after_group, after_description),
            },
        }
        if len(scope_groups) < 2 or not (
            "" < scan_time(scope_groups[1]["group"]) < scan_time(after_description)
        ):
            scopes.append({
                **scope_item,
                "status": "no_baseline",
                "message": ("Only one complete observation is retained for this scope."
                            if len(scope_groups) < 2 else
                            "The two saved observations lack distinct, known dates. Check the original evidence."),
                "baseline": None,
            })
            continue
        try:
            before_item = load_prepared_scan_group(
                DB_PATH, DATA_DIR, scope_groups[1]["selection_run_id"],
            )
        except (KeyError, RetainedScanAnalysisUnavailable) as exc:
            unavailable.append({
                "run_id": scope_groups[1]["selection_run_id"], "reason": str(exc),
            })
            scopes.append({
                **scope_item,
                "status": "baseline_unavailable",
                "message": "The prepared baseline could not be verified. Review Scan History.",
                "baseline": scope_groups[1]["group"],
            })
            continue
        before_group = before_item["manifests"]
        before_description = before_item["group"]
        before_evidence = _comparison_evidence(before_group, before_description)
        after_evidence = _comparison_evidence(after_group, after_description)
        comparison = _bounded_compare(
            before_item["analysis"],
            after_item["analysis"],
            before_evidence=before_evidence,
            after_evidence=after_evidence,
        )
        warnings = coverage_warnings(
            representative_coverage(before_group),
            representative_coverage(after_group), comparison,
        )
        for key in summary_keys:
            aggregate[key] += int((comparison.get("summary") or {}).get(key) or 0)
        scopes.append({
            **scope_item,
            "status": "comparison_complete",
            "message": "Compared the newest two complete observations for this scope.",
            "baseline": {
                **before_description,
                "comparison_name": _comparison_name(before_group, before_description),
            },
            "before": before_description,
            "after": after_description,
            "coverage_compatible": not warnings,
            "coverage_warnings": warnings,
            "saved_result_provenance": {
                "before": before_item["provenance"],
                "after": after_item["provenance"],
            },
            **comparison,
        })
    result = {
        "status": "network_changes_complete",
        "scope_count": total_scopes,
        "page_scope_count": len(scopes),
        "compared_scope_count": sum(
            item["status"] == "comparison_complete" for item in scopes
        ),
        "no_baseline_scope_count": sum(
            item["status"] == "no_baseline" for item in scopes
        ),
        "summary": aggregate,
        "scopes": scopes,
        "unavailable_saved_analyses": unavailable,
        "pagination": {
            "limit": limit,
            "offset": offset,
            "total": total_scopes,
            "has_more": offset + len(selected_scopes) < total_scopes,
            "selection_revision": selection_revision,
        },
    }
    _require_stable_hunting_retirement_token(
        retirement_token, operation="Changes Over Time",
    )
    return result


NETWORK_CONTROL_ROUTE_LIMIT = 50


def _network_control_route_text(route: dict) -> str:
    fields = (
        "network", "destination", "prefix", "target", "next_hop", "gateway",
        "via", "interface", "device", "protocol", "metric", "line",
    )
    return " ".join(
        str(route.get(field) or "") for field in fields
    ).casefold()


def _network_control_local_route(route: dict) -> bool:
    return bool(
        route.get("direct") is True
        or str(route.get("route_type") or "").casefold() == "connected"
        or str(route.get("protocol") or "").casefold() in {"connected", "local"}
    )


def _network_control_route_result(
    analysis: dict, *, scope: str | None = None, search: str = ""
) -> dict:
    routes = list((analysis.get("route_analysis") or {}).get("routes") or [])
    route_total = len(routes)
    selected_scope = scope or ("local" if route_total > NETWORK_CONTROL_ROUTE_LIMIT else "all")
    normalized_search = search.strip().casefold()
    matches = [
        route for route in routes
        if (selected_scope != "local" or _network_control_local_route(route))
        and (not normalized_search or normalized_search in _network_control_route_text(route))
    ]
    return {
        "routes": matches[:NETWORK_CONTROL_ROUTE_LIMIT],
        "route_total": route_total,
        "route_match_count": len(matches),
        "routes_limited": len(matches) > NETWORK_CONTROL_ROUTE_LIMIT,
        "route_scope": selected_scope,
        "route_search": search.strip(),
    }


def _network_control_device(analysis: dict) -> dict:
    policy = analysis.get("policy") or {}
    return {
        "run_id": analysis.get("run_id"),
        "device": analysis.get("device") or {},
        "collection": analysis.get("collection") or {},
        "evidence": analysis.get("evidence") or [],
        "route_analysis": _network_control_route_result(analysis),
        "policy": {
            "firewall_acl": policy.get("firewall_acl") or [],
            "nat": policy.get("nat") or [],
        },
    }


@app.get("/api/analysis/network-controls")
def analyze_current_network_controls() -> dict:
    """Expose newest retained routing and policy evidence without inferring permission."""
    devices = _latest_device_reachability_evidence()
    return {
        "status": "network_controls_complete",
        "device_count": len(devices),
        "route_count": sum(
            len((item.get("route_analysis") or {}).get("routes") or [])
            for item in devices
        ),
        "policy_count": sum(
            len((item.get("policy") or {}).get("firewall_acl") or [])
            for item in devices
        ),
        "nat_count": sum(
            len((item.get("policy") or {}).get("nat") or [])
            for item in devices
        ),
        "devices": [_network_control_device(item) for item in devices],
        "disclaimer": (
            "A retained route describes a possible forwarding path. Only explicit "
            "firewall or ACL evidence can support an allow or deny conclusion."
        ),
    }


@app.get("/api/analysis/network-controls/{run_id}/routes")
def analyze_network_control_routes(
    run_id: str,
    scope: str = Query(default="local", pattern="^(local|all)$"),
    search: str = Query(default="", max_length=200),
) -> dict:
    """Return one bounded, server-filtered page from a retained routing table."""
    analysis = next(
        (
            item for item in _latest_device_reachability_evidence()
            if str(item.get("run_id") or "") == run_id
        ),
        None,
    )
    if analysis is None:
        try:
            analysis = analyze_device_collection(
                run_id, include_command_attribution=False,
            )
        except DeviceCollectionDeleted:
            raise HTTPException(status_code=404, detail="Device collection was deleted") from None
        except (DeviceCollectionIncomplete, DeviceCollectionIntegrityError) as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None
        except (ValueError, FileNotFoundError, json.JSONDecodeError, OSError):
            raise HTTPException(status_code=404, detail="Device collection was not found") from None
    return {
        "status": "network_control_routes_complete",
        "run_id": run_id,
        **_network_control_route_result(analysis, scope=scope, search=search),
    }


def _latest_device_reachability_evidence() -> list[dict]:
    def snapshot():
        return capture_device_analysis_snapshot(
            db_path=DB_PATH, config_dir=CONFIG_DIR,
        )

    def build(context: dict) -> list[dict]:
        analyses = []
        for run_id in context["selected_run_ids"]:
            try:
                analyses.append(analyze_device_collection(
                    run_id,
                    include_correlations=False,
                    include_command_attribution=False,
                    read_only_verified=True,
                ))
            except (
                DeviceCollectionDeleted,
                DeviceCollectionIncomplete,
                DeviceCollectionIntegrityError,
                ValueError,
                FileNotFoundError,
                json.JSONDecodeError,
                OSError,
            ) as exc:
                raise HTTPException(
                    status_code=409,
                    detail=(
                        f"Current device evidence {run_id} could not be verified: {exc}. "
                        "Open Device History and retry local verification or review the "
                        "retained record."
                    ),
                ) from exc
        result = analyses
        for gateway in context["gateways"]:
            result = apply_external_gateway_role(result, gateway)
        return result

    try:
        return _DEVICE_ANALYSIS_CACHE.get(snapshot, build)
    except (DeviceEvidenceCatalogError, DeviceAnalysisSnapshotError) as exc:
        raise HTTPException(
            status_code=409,
            detail=(
                f"Current device evidence could not be verified: {exc}. "
                "Restart NCT to reconcile its device selector, then open Device "
                "History if the issue remains."
            ),
        ) from exc
    except EvidenceRetirementError as exc:
        raise HTTPException(
            status_code=503,
            detail=f"Current device retirement authority is unavailable: {exc}",
        ) from exc
    except NetworkEvidenceSourceChanged as exc:
        raise HTTPException(
            status_code=409,
            detail=(
                "Current device evidence changed repeatedly while the page was built. "
                "Retry after collection activity finishes."
            ),
        ) from exc


@app.get("/api/network-semantics/external-wan-gateway")
def external_wan_gateway_semantic() -> dict:
    environment = get_air_gapped_designation(DB_PATH)
    return {
        "status": "network_semantics_complete",
        "gateway": get_external_wan_gateway(DB_PATH),
        "gateways": get_external_wan_gateways(DB_PATH),
        **environment,
    }


@app.put("/api/network-semantics/air-gapped")
def update_air_gapped_network_semantic(
    payload: NetworkAirGapRequest, request: Request
) -> dict:
    analyst = request.state.analyst
    changed_by = analyst["username"] if analyst else "local-analyst"
    return {
        "status": "network_air_gap_designation_saved",
        **set_air_gapped_designation(
            DB_PATH, air_gapped=payload.air_gapped, changed_by=changed_by
        ),
        "gateway": get_external_wan_gateway(DB_PATH),
        "gateways": get_external_wan_gateways(DB_PATH),
    }


def _wan_gateway_suggestions(device_analyses: list[dict]) -> list[dict]:
    """Rank retained config leads while keeping analyst confirmation mandatory."""
    interface_owners: dict[str, list[dict]] = {}
    for analysis in device_analyses:
        for interface in analysis.get("interfaces") or []:
            try:
                address = str(ipaddress.ip_interface(str(interface.get("address") or "")).ip)
            except ValueError:
                continue
            interface_owners.setdefault(address, []).append(analysis)

    suggestions: list[dict] = []
    for analysis in device_analyses:
        device = analysis.get("device") or {}
        roles = set(device.get("roles") or []) | {str(device.get("type") or "").lower()}
        if not roles.intersection({"router", "firewall"}):
            continue
        defaults = (analysis.get("route_analysis") or {}).get("default_routes") or []
        for candidate in analysis.get("wan_candidates") or []:
            if int(candidate.get("score") or 0) <= 0:
                continue
            name = str(candidate.get("name") or "")
            networks = []
            for value in candidate.get("addresses") or []:
                try:
                    networks.append(ipaddress.ip_interface(str(value)).network)
                except ValueError:
                    continue
            matching_defaults = []
            for route in defaults:
                if str(route.get("interface") or "").casefold() == name.casefold():
                    matching_defaults.append(route)
                    continue
                try:
                    next_hop = ipaddress.ip_address(str(route.get("via") or ""))
                except ValueError:
                    continue
                if any(next_hop in network for network in networks):
                    matching_defaults.append(route)
            upstreams: list[str] = []
            exits_known_devices = False
            for route in matching_defaults:
                via = str(route.get("via") or "")
                if not via:
                    continue
                owners = [
                    item for item in interface_owners.get(via, [])
                    if item.get("run_id") != analysis.get("run_id")
                ]
                if owners:
                    upstreams.extend(
                        str((item.get("device") or {}).get("name") or (item.get("device") or {}).get("address") or "known routing device")
                        for item in owners
                    )
                else:
                    exits_known_devices = True
            score = int(candidate.get("score") or 0)
            reasons = list(candidate.get("reasons") or [])
            if exits_known_devices:
                score += 25
                reasons.append("Its default next hop leaves the set of pulled network devices.")
            if upstreams and not exits_known_devices:
                score -= 45
                reasons.append(
                    "Its default route points to another pulled device: "
                    + ", ".join(dict.fromkeys(upstreams))
                    + ". That device may be closer to the WAN boundary."
                )
            suggestions.append({
                "run_id": analysis.get("run_id"),
                "device_name": device.get("name"),
                "device_address": device.get("address"),
                "vendor": device.get("vendor"),
                "interface_name": name,
                "addresses": candidate.get("addresses") or [],
                "score": score,
                "confidence": "high" if score >= 80 else "medium" if score >= 45 else "low",
                "recommended": bool(candidate.get("recommended")) and not (
                    upstreams and not exits_known_devices
                ),
                "reasons": reasons,
                "evidence": candidate.get("evidence") or [],
            })
    return sorted(
        suggestions,
        key=lambda item: (
            not item["recommended"], -item["score"],
            str(item.get("device_name") or item.get("device_address") or "").casefold(),
            str(item.get("interface_name") or "").casefold(),
        ),
    )[:100]


@app.get("/api/network-semantics/wan-candidates")
def external_wan_gateway_candidates() -> dict:
    suggestions = _wan_gateway_suggestions(_latest_device_reachability_evidence())
    return {
        "status": "wan_gateway_candidates_complete",
        "suggestions": suggestions,
        "disclaimer": (
            "These are explainable leads from retained evidence, not confirmed WAN gateways. "
            "An operator must review and save the designation."
        ),
    }


@app.put("/api/network-semantics/external-wan-gateway")
def update_external_wan_gateway_semantic(
    payload: ExternalWanGatewayRequest, request: Request
) -> dict:
    analyst = request.state.analyst
    changed_by = analyst["username"] if analyst else "local-analyst"
    values = payload.model_dump()
    raw_address = str(values.get("device_address") or "").strip()
    try:
        canonical_address = str(ipaddress.ip_address(raw_address))
    except ValueError:
        canonical_address = raw_address
        if str(values.get("node_id") or "").startswith("ip:"):
            identity = str(values.get("device_name") or raw_address or "network-device")
            identity = re.sub(r"[^a-z0-9_.:-]+", "-", identity.casefold()).strip("-")
            values["node_id"] = f"device:{identity or 'network-device'}"
    else:
        values["device_address"] = canonical_address
        values["node_id"] = f"ip:{canonical_address}"
    return {
        "status": "external_wan_gateway_saved",
        "gateway": set_external_wan_gateway(
            DB_PATH,
            **values,
            changed_by=changed_by,
        ),
        "gateways": get_external_wan_gateways(DB_PATH),
        **get_air_gapped_designation(DB_PATH),
    }


@app.delete("/api/network-semantics/external-wan-gateway")
def delete_external_wan_gateway_semantic(
    slot: Literal["primary", "secondary"] = "primary",
) -> dict:
    return {
        "status": "external_wan_gateway_cleared",
        **clear_external_wan_gateway(DB_PATH, slot=slot),
        "gateways": get_external_wan_gateways(DB_PATH),
        **get_air_gapped_designation(DB_PATH),
    }


@app.get("/api/reachability/context")
def reachability_context() -> dict:
    retirement_token = _hunting_retirement_token()
    hunting = _latest_network_evidence()
    devices = _latest_device_reachability_evidence()
    result = {
        "status": "reachability_context_complete",
        "saved_networks": list_saved_networks(DB_PATH),
        "hosts": hunting.get("hosts") or [],
        "device_collections": len(devices),
        "external_wan_gateway": get_external_wan_gateway(DB_PATH),
        "devices": [
            {
                "name": (item.get("device") or {}).get("name"),
                "address": (item.get("device") or {}).get("address"),
                "type": (item.get("device") or {}).get("type"),
                "vendor": (item.get("device") or {}).get("vendor"),
                "run_id": item.get("run_id"),
                "interfaces": [
                    value.get("name") for value in item.get("interfaces") or []
                    if value.get("name")
                ],
                "interface_details": [
                    {
                        "name": value.get("name"),
                        "address": value.get("address"),
                        "network": value.get("network"),
                        "role": value.get("role"),
                    }
                    for value in item.get("interfaces") or [] if value.get("name")
                ],
            }
            for item in devices if str((item.get("device") or {}).get("type") or "").lower()
            in {"router", "firewall"}
        ],
    }
    _require_stable_hunting_retirement_token(retirement_token, operation="Reach")
    return result


@app.get("/api/reachability/policy-context/{run_id}")
def reachability_policy_context(
    run_id: str,
    traffic_target: Literal["forwarded", "router_local"] = "forwarded",
    interface_name: str | None = None,
) -> dict:
    retirement_token = _hunting_retirement_token()
    try:
        selected = next(
            item for item in _latest_device_reachability_evidence()
            if str(item.get("run_id") or "") == run_id
        )
    except StopIteration:
        raise HTTPException(status_code=404, detail="Retained device policy evidence was not found") from None
    result = {
        "status": "reachability_policy_context_complete",
        **policy_rule_context(
            selected, traffic_target=traffic_target, interface_name=interface_name,
        ),
    }
    _require_stable_hunting_retirement_token(retirement_token, operation="Reach")
    return result


@app.post("/api/reachability/policy-template")
def reachability_policy_template(query: ReachabilityPolicyTemplateQuery) -> dict:
    retirement_token = _hunting_retirement_token()
    try:
        devices = _latest_device_reachability_evidence()
        selected = next(
            item for item in devices
            if query.device_key in {
                str(item.get("run_id") or ""),
                str((item.get("device") or {}).get("address") or ""),
                str((item.get("device") or {}).get("name") or ""),
            }
        )
        result = {
            "status": "reachability_policy_template_complete",
            **build_vendor_policy_rule(
                analysis=selected,
                source_text=query.source,
                destination_text=query.destination,
                protocol=query.protocol,
                port=query.port,
                action=query.action,
                interface_name=query.interface_name,
                insertion_index=query.insertion_index,
                template_id=query.template_id,
                source_external=query.source_external,
                traffic_target=query.traffic_target,
            ),
        }
        _require_stable_hunting_retirement_token(
            retirement_token, operation="Reach",
        )
        return result
    except StopIteration:
        raise HTTPException(status_code=404, detail="Retained device policy evidence was not found") from None
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None


@app.post("/api/reachability/evaluate")
def evaluate_retained_reachability(query: ReachabilityQuery) -> dict:
    retirement_token = _hunting_retirement_token()
    try:
        values = {
            "source_text": query.source,
            "destination_text": query.destination,
            "protocol": query.protocol,
            "port": query.port,
            "flow_state": query.flow_state,
            "source_external": query.source_external,
            "hunting": _latest_network_evidence(),
            "saved_networks": list_saved_networks(DB_PATH),
            "device_analyses": _latest_device_reachability_evidence(),
        }
        destination = query.destination.strip()
        if "/" in destination:
            parsed = ipaddress.ip_network(destination, strict=False)
            if parsed.version == 4 and parsed.num_addresses > 1:
                result = evaluate_reachability_range(**values)
                _require_stable_hunting_retirement_token(
                    retirement_token, operation="Reach",
                )
                return result
        result = evaluate_reachability(**values)
        _require_stable_hunting_retirement_token(
            retirement_token, operation="Reach",
        )
        return result
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None


@app.post("/api/reachability/exposure-report")
def generate_source_exposure_report() -> dict:
    retirement_token = _hunting_retirement_token()
    hunting = _latest_network_evidence()
    result = build_source_exposure_report(
        hunting=hunting,
        saved_networks=list_saved_networks(DB_PATH),
        device_analyses=_latest_device_reachability_evidence(),
        searchsploit=enrich_hunting_with_searchsploit(hunting),
    )
    _require_stable_hunting_retirement_token(retirement_token, operation="Reach")
    return result


def _report_authority(targets=(), reports=()) -> dict:
    try:
        with connect_database(DB_PATH, read_only=True) as db:
            db.execute("BEGIN")
            for target in targets:
                require_current_target(db, target)
            for record in reports:
                require_supported_names(db, DB_PATH, record["report"], record["source_dependencies"])
            return retirement_authority_token(db)
    except RetiredEvidenceDependency as exc:
        raise HTTPException(status_code=409, detail="Network or supporting evidence changed. Refresh the report list.") from exc
    except (EvidenceRetirementError, sqlite3.Error) as exc:
        raise HTTPException(status_code=503, detail="Cannot verify retirement history.") from exc


def _check_report_authority(expected: dict, targets, reports) -> None:
    if _report_authority(targets, reports) != expected:
        raise HTTPException(status_code=409, detail="Retained evidence changed. Refresh the report list.")


def _saved_network_for_report(saved_network_id: str) -> tuple[dict, list[dict]]:
    networks = list_saved_networks(DB_PATH)
    network = next(
        (item for item in networks if item.get("saved_network_id") == saved_network_id),
        None,
    )
    if network is None:
        raise HTTPException(status_code=404, detail="Saved Network was not found")
    network = _report_networks_with_scope([network])[0]
    return network, networks


def _report_networks_with_scope(networks: list[dict]) -> list[dict]:
    return [
        {**network, "scope_id": (network.get("network_scope_association") or {}).get("scope_id")}
        for network in attach_scope_associations(DB_PATH, networks)
    ]


@app.get("/api/reachability/exposure-reports")
def list_retained_exposure_reports() -> dict:
    retirement_token = _report_authority()
    hunting = _latest_network_evidence()
    networks = _report_networks_with_scope(list_saved_networks(DB_PATH))
    try:
        checked = []
        reports = list_exposure_report_summaries(DB_PATH, networks, hunting, active_only=True, checked_reports=checked)
    except (EvidenceRetirementError, sqlite3.Error) as exc:
        raise HTTPException(status_code=503, detail="Cannot verify retirement history.") from exc
    result = {
        "status": "exposure_report_catalog_complete",
        "reports": reports,
        "disclaimer": "Freshness compares retained observed ports and sends no network traffic.",
    }
    _check_report_authority(retirement_token, networks, checked)
    return result


@app.get("/api/reachability/exposure-reports/{saved_network_id}")
def get_retained_exposure_report(saved_network_id: str) -> dict:
    retirement_token = _report_authority()
    network, _ = _saved_network_for_report(saved_network_id)
    try:
        record = get_exposure_report(DB_PATH, saved_network_id, active_only=True)
    except (EvidenceRetirementError, sqlite3.Error) as exc:
        raise HTTPException(status_code=503, detail="Cannot verify retirement history.") from exc
    if record is None or not matches_network(record, network):
        raise HTTPException(status_code=404, detail="No active exposure report is available for this Saved Network")
    current = exposure_port_snapshot(_latest_network_evidence(), network["cidr"], network.get("scope_id"))
    result = {
        "status": "retained_exposure_report_complete",
        "summary": exposure_report_status(record, current),
        "report": record["report"],
    }
    _check_report_authority(retirement_token, [network], [record])
    return result


@app.post("/api/reachability/exposure-reports/{saved_network_id}")
def generate_retained_exposure_report(saved_network_id: str, request: Request) -> dict:
    target, networks = _saved_network_for_report(saved_network_id)
    report_authority_token = _report_authority()
    hunting = _latest_network_evidence(for_report=True)
    device_analyses = _latest_device_reachability_evidence()
    try:
        report = build_source_exposure_report(
            hunting=hunting,
            saved_networks=networks,
            device_analyses=device_analyses,
            searchsploit=enrich_hunting_with_searchsploit(hunting),
            target_network=target,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    analyst = request.state.analyst
    generated_by = analyst["username"] if analyst else "local operator"
    snapshot = exposure_port_snapshot(hunting, target["cidr"], target.get("scope_id"))
    dependencies, complete = report_dependencies(hunting, device_analyses, report, snapshot)
    try:
        save_exposure_report(
            DB_PATH,
            saved_network=target,
            generated_by=generated_by,
            port_snapshot=snapshot,
            report=report,
            source_dependencies=dependencies,
            complete=complete,
            authority_token=report_authority_token,
        )
        saved = get_exposure_report(DB_PATH, saved_network_id, active_only=True)
    except (EvidenceRetirementError, RetiredEvidenceDependency) as exc:
        raise HTTPException(
            status_code=409,
            detail="Retained evidence changed while this report was built. Retry the request.",
        ) from exc
    _check_report_authority(report_authority_token, [target], [saved] if saved else [])
    if (not saved or saved["retirement_authority"] != report_authority_token or saved["complete"] != complete
            or saved["report"] != report or saved["generated_by"] != generated_by
            or saved["port_snapshot"] != snapshot or saved["source_dependencies"] != dependencies):
        raise HTTPException(status_code=409, detail="Saved report changed. Refresh and check the latest report.")
    return {
        "status": "retained_exposure_report_generated",
        "summary": exposure_report_status(saved, snapshot),
        "report": report,
    }


@app.post("/api/reachability/simulate-policy")
def simulate_retained_policy_control(query: ReachabilitySimulationQuery) -> dict:
    retirement_token = _hunting_retirement_token()
    try:
        result = simulate_proposed_policy_control(
            source_text=query.source,
            destination_text=query.destination,
            protocol=query.protocol,
            port=query.port,
            flow_state=query.flow_state,
            source_external=query.source_external,
            action=query.action,
            device_key=query.device_key,
            interface_name=query.interface_name,
            insertion_index=query.insertion_index,
            vendor_rule=query.vendor_rule,
            template_id=query.template_id,
            traffic_target=query.traffic_target,
            hunting=_latest_network_evidence(),
            saved_networks=list_saved_networks(DB_PATH),
            device_analyses=_latest_device_reachability_evidence(),
        )
        _require_stable_hunting_retirement_token(
            retirement_token, operation="Reach",
        )
        return result
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None


@app.post("/api/reachability/simulate-route")
def simulate_retained_route_control(query: ReachabilityRouteSimulationQuery) -> dict:
    retirement_token = _hunting_retirement_token()
    try:
        result = simulate_proposed_route_control(
            source_text=query.source,
            destination_text=query.destination,
            protocol=query.protocol,
            port=query.port,
            flow_state=query.flow_state,
            source_external=query.source_external,
            action=query.action,
            device_key=query.device_key,
            route_network=query.route_network,
            route_interface=query.route_interface,
            next_hop=query.next_hop,
            priority_kind=query.priority_kind,
            priority_value=query.priority_value,
            hunting=_latest_network_evidence(),
            saved_networks=list_saved_networks(DB_PATH),
            device_analyses=_latest_device_reachability_evidence(),
        )
        _require_stable_hunting_retirement_token(
            retirement_token, operation="Reach",
        )
        return result
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None


@app.post("/api/reachability/simulate-change-scenario")
def simulate_retained_change_scenario(query: ReachabilityChangeScenarioQuery) -> dict:
    retirement_token = _hunting_retirement_token()
    try:
        result = simulate_proposed_change_scenario(
            source_text=query.source,
            destination_text=query.destination,
            protocol=query.protocol,
            port=query.port,
            flow_state=query.flow_state,
            source_external=query.source_external,
            policy_only=query.policy_only,
            route=query.route.model_dump() if query.route else None,
            policy=query.policy.model_dump(),
            hunting=_latest_network_evidence(),
            saved_networks=list_saved_networks(DB_PATH),
            device_analyses=_latest_device_reachability_evidence(),
        )
        _require_stable_hunting_retirement_token(
            retirement_token, operation="Reach",
        )
        return result
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None


@app.get("/api/hunting/compare")
def compare_hunting_scans(before: str, after: str) -> dict:
    if before == after:
        raise HTTPException(status_code=422, detail="Choose two different scans")
    before_saved = _completed_prepared_scan_group_or_http(before, capability="Hunt comparison")
    after_saved = _completed_prepared_scan_group_or_http(after, capability="Hunt comparison")
    before_group, after_group = before_saved["manifests"], after_saved["manifests"]
    scope = _require_matching_comparison_scope(before_group, after_group)
    _require_active_hunting_groups(before_group, after_group)
    before_description, after_description = before_saved["group"], after_saved["group"]
    before_result = build_hunting_analysis(
        annotate_scan_scope(before_saved["analysis"], scope),
        evidence={
            **before_description,
            "comparison_name": _comparison_name(before_group, before_description),
            "evidence": _comparison_evidence(before_group, before_description),
        },
        subnets=_hunting_subnets(before_group),
    )
    after_result = build_hunting_analysis(
        annotate_scan_scope(after_saved["analysis"], scope),
        evidence={
            **after_description,
            "comparison_name": _comparison_name(after_group, after_description),
            "evidence": _comparison_evidence(after_group, after_description),
        },
        subnets=_hunting_subnets(after_group),
    )
    comparison = compare_hunting_results(before_result, after_result)
    _enforce_comparison_bounds(comparison)
    warnings = coverage_warnings(
        representative_coverage(before_group), representative_coverage(after_group), comparison
    )
    result = {
        **comparison,
        "coverage_compatible": not warnings,
        "coverage_warnings": warnings,
        "saved_result_provenance": {
            "before": before_saved["provenance"],
            "after": after_saved["provenance"],
        },
    }
    _require_active_hunting_groups(before_group, after_group)
    return result


@app.get("/api/hunting/{run_id}/overview")
def analyze_hunting_scan_overview(run_id: str, scope: str = "") -> dict:
    try:
        return _scoped_hunt_overview(run_id, scope)
    except HuntProjectionError as exc:
        _hunt_projection_error(exc)


@app.get("/api/hunting/{run_id}/page")
def analyze_hunting_scan_page(
    run_id: str,
    revision: str = Query(min_length=64, max_length=64),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    search: str = Query(default="", max_length=200),
    scope: str = Query(default="", max_length=200),
    os: str = Query(default="", max_length=200),
    subnet: str = Query(default="", max_length=200),
    device_type: str = Query(default="", max_length=200),
    dataset: str = Query(default="", max_length=200),
    protocol: str = Query(default="", max_length=20),
    capability: str = Query(default="", max_length=100),
    nonstandard: bool = False,
    matched_only: bool = False,
    cve: str = Query(default="", max_length=40),
    cve_year: str = Query(default="", max_length=4),
    cve_status: str = Query(default="", pattern="^(|with_cve|without_cve)$"),
    exposure: str = Query(default="", max_length=100),
) -> dict:
    try:
        return page_hunt_inventory(
            _latest_hunt_view(run_id),
            limit=limit,
            offset=offset,
            expected_revision=revision,
            filters=_hunt_filters(
                search=search, os=os, scope=scope, subnet=subnet, device_type=device_type,
                dataset=dataset, protocol=protocol, capability=capability,
                nonstandard=nonstandard, matched_only=matched_only, cve=cve,
                cve_year=cve_year, cve_status=cve_status, exposure=exposure,
            ),
        )
    except HuntProjectionError as exc:
        _hunt_projection_error(exc)


@app.get("/api/hunting/{run_id}/export.csv")
def export_hunting_scan_csv(
    run_id: str,
    revision: str = Query(min_length=64, max_length=64),
    search: str = Query(default="", max_length=200),
    scope: str = Query(default="", max_length=200),
    os: str = Query(default="", max_length=200),
    subnet: str = Query(default="", max_length=200),
    device_type: str = Query(default="", max_length=200),
    dataset: str = Query(default="", max_length=200),
    protocol: str = Query(default="", max_length=20),
    capability: str = Query(default="", max_length=100),
    nonstandard: bool = False,
    matched_only: bool = False,
    cve: str = Query(default="", max_length=40),
    cve_year: str = Query(default="", max_length=4),
    cve_status: str = Query(default="", pattern="^(|with_cve|without_cve)$"),
    exposure: str = Query(default="", max_length=100),
) -> Response:
    return _hunt_csv_response(run_id, revision, _hunt_filters(
        search=search, os=os, scope=scope, subnet=subnet, device_type=device_type,
        dataset=dataset, protocol=protocol, capability=capability,
        nonstandard=nonstandard, matched_only=matched_only, cve=cve,
        cve_year=cve_year, cve_status=cve_status, exposure=exposure,
    ))


@app.get("/api/hunting/{run_id}/export.json")
def export_hunting_scan_json(
    request: Request,
    run_id: str,
    revision: str = Query(min_length=64, max_length=64),
    search: str = Query(default="", max_length=200),
    scope: str = Query(default="", max_length=200),
    os: str = Query(default="", max_length=200),
    subnet: str = Query(default="", max_length=200),
    device_type: str = Query(default="", max_length=200),
    dataset: str = Query(default="", max_length=200),
    protocol: str = Query(default="", max_length=20),
    capability: str = Query(default="", max_length=100),
    nonstandard: bool = False,
    matched_only: bool = False,
    cve: str = Query(default="", max_length=40),
    cve_year: str = Query(default="", max_length=4),
    cve_status: str = Query(default="", pattern="^(|with_cve|without_cve)$"),
    exposure: str = Query(default="", max_length=100),
) -> Response:
    return _hunt_json_response(request, run_id, revision, _hunt_filters(
        search=search, os=os, scope=scope, subnet=subnet, device_type=device_type,
        dataset=dataset, protocol=protocol, capability=capability,
        nonstandard=nonstandard, matched_only=matched_only, cve=cve,
        cve_year=cve_year, cve_status=cve_status, exposure=exposure,
    ))


@app.get("/api/hunting/{run_id}")
def analyze_hunting_scan(run_id: str) -> dict:
    return _latest_hunt_view(run_id)


@app.get("/api/searchsploit/status")
def get_searchsploit_status() -> dict:
    return searchsploit_status()


@app.post("/api/searchsploit/database/update-online")
def update_searchsploit_database_online(request: Request) -> dict:
    require_storage_admin(request)
    try:
        return update_searchsploit_from_internet()
    except (OSError, ValueError) as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@app.post("/api/searchsploit/database/upload")
async def upload_searchsploit_database(
    request: Request, file: UploadFile = File(...)
) -> dict:
    require_storage_admin(request)
    incoming = DATA_DIR / "searchsploit" / ".incoming"
    incoming.mkdir(parents=True, exist_ok=True)
    archive_path = incoming / f"upload-{uuid.uuid4().hex}.archive"
    total = 0
    try:
        with archive_path.open("wb") as output:
            while chunk := await file.read(1024 * 1024):
                total += len(chunk)
                if total > MAX_ARCHIVE_BYTES:
                    raise HTTPException(
                        status_code=413,
                        detail="The update archive is larger than the 1.5 GB limit.",
                    )
                output.write(chunk)
        try:
            return install_searchsploit_archive(
                archive_path,
                source=f"uploaded:{Path(file.filename or 'offline-update').name}",
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    finally:
        await file.close()
        archive_path.unlink(missing_ok=True)


@app.post("/api/searchsploit/database/rollback/{version_id}")
def rollback_searchsploit_database_version(request: Request, version_id: str) -> dict:
    require_storage_admin(request)
    try:
        return rollback_searchsploit_database(version_id)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/searchsploit/hunting/network")
def searchsploit_hunting_network() -> dict:
    hunting = analyze_hunting_network()
    return hunting["searchsploit"]


@app.post("/api/searchsploit/hunting/{run_id}")
def searchsploit_hunting_scan(run_id: str) -> dict:
    hunting = analyze_hunting_scan(run_id)
    return hunting["searchsploit"]


@app.get("/api/scan-comparisons/candidates")
def comparison_candidates(
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> dict:
    page = list_prepared_scan_groups(DB_PATH, DATA_DIR, limit=limit, offset=offset)
    candidates = []
    scopes = retained_nmap_run_scopes(DB_PATH, [
        manifest["run_id"] for item in page["items"] for manifest in item["manifests"]
    ])
    for retained in page["items"]:
        group = retained["manifests"]
        description = retained["group"]
        first = group[0]
        candidates.append({
            **description,
            "selection_run_id": description["run_ids"][-1],
            "network_scope": _shared_run_scope(group, scopes),
            "comparison_name": _comparison_name(group, description),
            "scheduled": bool(first.get("scheduled") or first.get("schedule_id")),
            "profile": first.get("profile") or first.get("profile_name"),
            "profile_id": first.get("profile_id"),
            "profile_version": first.get("profile_version"),
            "coverage": representative_coverage(group),
            "evidence": _comparison_evidence(group, description),
            "saved_result_provenance": retained["provenance"],
        })
    return {
        "items": candidates,
        "unavailable": page.get("unavailable") or [],
        "pagination": page["pagination"],
    }


@app.get("/api/scan-comparisons/compare")
def compare_selected_scan_groups(first: str, second: str) -> dict:
    selected = [
        _completed_prepared_scan_group_or_http(first, capability="Scan comparison"),
        _completed_prepared_scan_group_or_http(second, capability="Scan comparison"),
    ]
    if selected[0]["group"]["group_id"] == selected[1]["group"]["group_id"]:
        raise HTTPException(status_code=422, detail="Choose two different scans")
    times = [scan_time(item["group"]) for item in selected]
    if not all(times) or times[0] == times[1]:
        raise HTTPException(status_code=422, detail="Choose two scans with distinct, known dates and time zones.")
    if times[0] > times[1]:
        selected.reverse()
    selected_groups = [item["manifests"] for item in selected]
    before_group, after_group = selected_groups
    _require_matching_comparison_scope(before_group, after_group)
    before_description, after_description = selected[0]["group"], selected[1]["group"]
    before_evidence = _comparison_evidence(before_group, before_description)
    after_evidence = _comparison_evidence(after_group, after_description)
    result = _bounded_compare(
        selected[0]["analysis"],
        selected[1]["analysis"],
        before_evidence=before_evidence,
        after_evidence=after_evidence,
    )
    _require_active_hunting_groups(before_group, after_group)
    warnings = coverage_warnings(
        representative_coverage(before_group), representative_coverage(after_group), result
    )
    return {
        "status": "comparison_complete",
        "before": {**before_description, "comparison_name": _comparison_name(before_group, before_description)},
        "after": {**after_description, "comparison_name": _comparison_name(after_group, after_description)},
        "coverage_compatible": not warnings,
        "coverage_warnings": warnings,
        "saved_result_provenance": {
            "before": selected[0]["provenance"],
            "after": selected[1]["provenance"],
        },
        **result,
    }


@app.get("/api/scan-runs/{run_id}/comparison")
def compare_scan_run_to_previous_scope(run_id: str) -> dict:
    current = _completed_prepared_scan_group_or_http(run_id, capability="Scan comparison")
    current_description = current["group"]
    current_time = scan_time(current_description)
    fingerprint = (current_description.get("scope") or {}).get("fingerprint")
    try:
        metadata = list_prepared_scan_group_metadata(DB_PATH)
    except RetainedScanAnalysisUnavailable as exc:
        raise HTTPException(
            status_code=422, detail={"code": exc.code, "message": str(exc)},
        ) from exc
    current_scopes = retained_nmap_run_scopes(
        DB_PATH, [run["run_id"] for item in metadata for run in item["manifests"]],
    )
    scope_key = _hunting_scope_tokens(current["manifests"], current_scopes)
    baseline_metadata = next((
        item for item in metadata
        if item["group"].get("group_id") != current_description.get("group_id")
        and (item["group"].get("scope") or {}).get("fingerprint") == fingerprint
        and _hunting_scope_tokens(item["manifests"], current_scopes) == scope_key
        and "" < scan_time(item["group"]) < current_time
    ), None)
    if baseline_metadata is None:
        return {
            "status": "no_baseline",
            "message": "No earlier prepared saved analysis has the same effective target scope after exclusions.",
            "current": current_description,
            "baseline": None,
        }
    baseline = _completed_prepared_scan_group_or_http(
        baseline_metadata["selection_run_id"], capability="Scan comparison",
    )
    before_manifests, after_manifests = baseline["manifests"], current["manifests"]
    _require_matching_comparison_scope(before_manifests, after_manifests)
    before_description, after_description = baseline["group"], current_description
    before_evidence = _comparison_evidence(before_manifests, before_description)
    after_evidence = _comparison_evidence(after_manifests, after_description)
    result = _bounded_compare(
        baseline["analysis"],
        current["analysis"],
        before_evidence=before_evidence,
        after_evidence=after_evidence,
    )
    _require_active_hunting_groups(before_manifests, after_manifests)
    warnings = coverage_warnings(
        representative_coverage(before_manifests),
        representative_coverage(after_manifests), result,
    )
    return {
        "status": "baseline_found",
        "message": "Compared with the latest earlier prepared saved analysis of the same effective scope.",
        "current": current_description,
        "baseline": before_description,
        "coverage_compatible": not warnings,
        "coverage_warnings": warnings,
        "saved_result_provenance": {
            "before": baseline["provenance"],
            "after": current["provenance"],
        },
        **result,
    }


@app.get("/api/imports/{sha256}/raw")
def download_imported_xml(sha256: str) -> FileResponse:
    try:
        item = get_import_history_item(sha256, DB_PATH)
        if item is None:
            raise HTTPException(status_code=404, detail="Import not found")
        with connect_database(DB_PATH, read_only=True) as db:
            db.execute("BEGIN")
            row = db.execute(
                "SELECT stored_path FROM imports WHERE sha256 = ?", (sha256,)
            ).fetchone()
            if row is not None:
                require_active_registered_content(
                    db, source_family=NMAP_IMPORT,
                    source_kind=NMAP_IMPORT, sha256=sha256,
                )
    except RetiredEvidenceDependency:
        raise HTTPException(status_code=404, detail="Import not found") from None
    except EvidenceRetirementError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from None
    if row is None:
        raise HTTPException(status_code=404, detail="Import not found")
    path = Path(row[0]).resolve()
    import_root = IMPORT_DIR.resolve()
    artifact = get_artifact(DB_PATH, sha256)
    registered_path = (
        Path(artifact["canonical_path"]).resolve()
        if artifact is not None
        else None
    )
    legacy_import = path.parent == import_root
    registered_import = registered_path is not None and path == registered_path
    if not path.is_file() or not (legacy_import or registered_import):
        raise HTTPException(status_code=404, detail="Imported XML is not available")
    try:
        final_item = get_import_history_item(sha256, DB_PATH)
    except EvidenceRetirementError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from None
    if final_item is None:
        raise HTTPException(status_code=404, detail="Import not found")
    return FileResponse(
        path, media_type="application/xml", filename=final_item["filename"],
    )


def csv_download(content: bytes, filename: str) -> StreamingResponse:
    return StreamingResponse(
        io.BytesIO(content),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def compact_export_filename(label: str, identifier: str, suffix: str) -> str:
    """Keep recognizable NCT exports comfortably below Windows path limits."""
    stem = safe_name(Path(label).stem, "results")[:36].rstrip("-._") or "results"
    short_id = safe_name(identifier, "export")[:8]
    return f"NCT-{stem}-{short_id}-{suffix}.csv"


def _import_for_export(sha256: str) -> dict:
    try:
        item = get_import_history_item(sha256, DB_PATH)
        if item is None:
            raise HTTPException(status_code=404, detail="Import not found")
        analysis = item["analysis"]
        annotate_scan_scope(analysis, retained_nmap_import_scopes(DB_PATH, [sha256]).get(sha256))
        apply_analysis_host_identities(analysis, DB_PATH, import_sha256=sha256)
        return item
    except EvidenceRetirementError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from None


def _export_identities(analysis: dict) -> list:
    return [(scoped_address(host), host.get("hostname"), (host.get("analyst_hostname") or {}).get("decision_id"),
             host.get("analyst_os_override"))
            for host in analysis.get("hosts") or []]


def _export_import(sha256: str, rows, fields, suffix: str) -> StreamingResponse:
    analysis = _import_for_export(sha256)["analysis"]
    apply_analysis_os_overrides(analysis, DB_PATH)
    before = _export_identities(analysis)
    content = rows_to_csv(rows(analysis), fields)
    # An identical upload can survive withdrawal of the reviewed encounter.
    current = _import_for_export(sha256)
    apply_analysis_os_overrides(current["analysis"], DB_PATH)
    if _export_identities(current["analysis"]) != before:
        raise HTTPException(status_code=409, detail="Scope, hostname or operating system decision changed. Export again.")
    return csv_download(content, compact_export_filename(
        current.get("display_name") or current["filename"], sha256, suffix,
    ))


@app.get("/api/imports/{sha256}/exports/hosts.csv")
def export_import_host_summary(sha256: str) -> StreamingResponse:
    return _export_import(sha256, host_summary_rows, HOST_SUMMARY_FIELDS, "hosts")


@app.get("/api/imports/{sha256}/exports/ports.csv")
def export_import_ports(sha256: str) -> StreamingResponse:
    return _export_import(sha256, port_level_rows, PORT_LEVEL_FIELDS, "ports")


HTML = r'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Nmap Terrain Analyzer</title>
<style>
:root{--bg:#091016;--panel:#111c25;--line:#263541;--text:#edf6fb;--muted:#93a8b5;--accent:#53d1b6;--accent2:#64a9ff;--bad:#ff837a;--warn:#ffc66d}*{box-sizing:border-box}body{margin:0;background:radial-gradient(circle at top right,#102c35 0,#091016 42%);color:var(--text);font:15px system-ui,sans-serif;min-height:100vh}.wrap{max-width:1080px;margin:auto;padding:38px 20px 70px}header{display:flex;justify-content:space-between;gap:20px;align-items:end;margin-bottom:26px}h1{margin:0;font-size:34px;letter-spacing:-1px}header p{color:var(--muted);margin:7px 0 0}.badge{border:1px solid #327a6d;color:var(--accent);padding:7px 10px;border-radius:99px;font-size:12px;white-space:nowrap}.tabs{display:flex;gap:8px;margin-bottom:14px}.tab{background:#13212b;color:var(--muted);border:1px solid var(--line);padding:10px 15px;border-radius:10px;cursor:pointer}.tab.active{color:#06130f;background:var(--accent);border-color:var(--accent)}.panel{display:none;background:rgba(17,28,37,.94);border:1px solid var(--line);border-radius:16px;padding:24px;box-shadow:0 22px 70px #0005}.panel.active{display:block}.grid{display:grid;grid-template-columns:1fr 1fr;gap:16px}.full{grid-column:1/-1}label{display:block;color:#b9cbd5;font-weight:600;margin-bottom:7px}input,select,textarea{width:100%;background:#0b141b;border:1px solid #344754;color:var(--text);border-radius:9px;padding:11px 12px;font:inherit}textarea{min-height:100px;resize:vertical}.hint{color:var(--muted);font-size:12px;margin-top:6px}.segment{background:#0d171e;border:1px solid var(--line);border-radius:12px;padding:15px;margin-bottom:10px}.row{display:flex;gap:10px}.row>:first-child{flex:1}.remove{width:auto;background:#321b20;border-color:#63313b;color:#ffaaa3}.button{background:var(--accent);border:0;color:#06130f;font-weight:800;padding:12px 17px;border-radius:10px;cursor:pointer;width:auto}.secondary{background:#183144;color:#bfe0fa;border:1px solid #31546b}.actions{display:flex;gap:10px;align-items:center;margin-top:20px}.status{margin-top:18px;padding:13px;border-radius:10px;background:#0b141b;border:1px solid var(--line);color:var(--muted);display:none}.status.show{display:block}.status.error{border-color:#6c3336;color:#ffaaa3}.cards{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin:14px 0}.card{padding:13px;background:#0b141b;border-radius:10px}.card b{font-size:24px;display:block;color:var(--accent2)}table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;padding:8px;border-bottom:1px solid var(--line);vertical-align:top}th{color:var(--muted)}code{color:#9cd4ff}.filterbar{display:grid;grid-template-columns:2fr 1fr;gap:12px;margin:20px 0}.port-chip{display:block;padding:5px 7px;margin:0 0 4px;border-left:3px solid transparent;border-radius:5px}.port-chip.outlier{background:#4a3218;border-left-color:var(--warn);color:#ffe1ad}.outlier-tag{display:inline-block;margin-left:7px;padding:2px 5px;border-radius:99px;background:var(--warn);color:#291906;font-size:10px;font-weight:900;text-transform:uppercase}.group-label{display:inline-block;margin-top:5px;color:var(--accent2);font-weight:700}.os-inferred{color:#ffe1ad;font-weight:800;text-decoration:underline dotted;text-underline-offset:3px}.os-inferred .badge{margin-left:4px;padding:2px 6px;border-color:#9b762f;color:#ffe1ad}.os-inferred-evidence{display:block;margin-top:4px;color:#d4b77f;font-size:11px;font-weight:500}.outlier-group{margin:12px 0 18px;padding:15px;background:#0b141b;border:1px solid var(--line);border-radius:11px}.outlier-group h4{margin:0 0 8px}.empty{color:var(--muted);font-style:italic}.table-wrap{overflow-x:auto}@media(max-width:700px){.grid,.cards,.filterbar{grid-template-columns:1fr}header{display:block}.badge{display:inline-block;margin-top:12px}}

    #analysis-history-panel { margin-top:18px; padding:16px; border:1px solid #243b47; border-radius:12px; background:rgba(15,29,39,.95); }
    #analysis-history-panel h3 { margin:0 0 6px; }
    .analysis-history-actions { display:flex; flex-wrap:wrap; gap:8px; align-items:center; margin:10px 0; }
    .analysis-history-actions button { border:1px solid #3b6f91; background:#174665; color:#fff; border-radius:7px; padding:8px 11px; font-weight:700; cursor:pointer; }
    .analysis-history-actions button:hover { background:#1d587d; }
    .analysis-history-actions button:disabled { opacity:.55; cursor:not-allowed; }
    .analysis-history-table { width:100%; border-collapse:collapse; font-size:12px; }
    .analysis-history-table th,.analysis-history-table td { text-align:left; vertical-align:top; padding:7px 6px; border-bottom:1px solid #263f49; }
    .analysis-history-table th { color:#9eb0b8; text-transform:uppercase; letter-spacing:.04em; font-size:10px; }
    .analysis-history-table a,.analysis-history-table button { color:#8be1d0; background:none; border:0; cursor:pointer; font:inherit; text-decoration:underline; padding:0; }
    .analysis-history-results { margin-top:12px; padding:12px; border:1px solid #294753; border-radius:8px; background:#0b1b24; }
    .analysis-history-results:empty { display:none; }
    .analysis-history-results ul { margin:6px 0 0; padding-left:20px; }
    .analysis-history-results li { margin:4px 0; }
    .analysis-history-muted { color:#9eb0b8; }
    .analysis-history-good { color:#61d095; }
    .analysis-history-warning { color:#f4c95d; }
    .table-wrap[data-nct-table-mode="static"] { overflow-x:auto; overflow-y:visible; }
    .table-wrap[data-nct-table-mode="static"] thead th,.analysis-history-table thead th { position:static; top:auto; background:#0b141b; box-shadow:0 2px 0 #344754; }
</style></head><body><main class="wrap">
<header><div><h1>Nmap Terrain Analyzer</h1><p>Build on PythonTool · scan from Kali · return XML for terrain analysis.</p></div><span class="badge">Generator only · never executes Nmap</span></header>
<div class="tabs"><button class="tab active" data-target="generate">Build scan package</button><button class="tab" data-target="analyze">Analyze Nmap XML</button><a href='/operator' style='display:inline-block;margin-left:.5rem;padding:.55rem .9rem;border:1px solid #3b82f6;border-radius:.5rem;color:#bfdbfe;text-decoration:none'>Automated Scan</a><a href='/device-config' style='display:inline-block;margin-left:.5rem;padding:.55rem .9rem;border:1px solid #3b82f6;border-radius:.5rem;color:#bfdbfe;text-decoration:none'>Device Configurations</a><a href="/network-map" style="display:inline-block;margin-left:.5rem;padding:.55rem .9rem;border:1px solid #3b82f6;border-radius:.5rem;color:#bfdbfe;text-decoration:none">Network Map</a></div>
<section id="generate" class="panel active"><form id="campaignForm"><div class="grid">
<div><label>Campaign name</label><input id="campaign" required placeholder="Range exercise 04"></div>
<div><label>Scan profile</label><select id="profile"><option value="standard">Standard · top 1,000 ports</option><option value="comprehensive">Comprehensive · all ports</option></select></div>
<div class="full"><label>Terrain segments</label><div id="segments"></div><button type="button" class="button secondary" id="addSegment">+ Add segment</button><p class="hint">Use IPv4 addresses or CIDRs. Each chunk stays inside its named terrain segment.</p></div>
<div><label>No-strike certification</label><select id="noStrikeMode"><option value="entered">I entered the definitive no-strike list</option><option value="none">There are no no-strike addresses</option></select></div>
<div><label>Addresses per chunk</label><input id="chunkSize" type="number" value="256" min="1" max="4096"></div>
<div class="full" id="noStrikeBox"><label>Definitive no-strike list</label><textarea id="noStrike" placeholder="192.168.1.1&#10;192.168.1.50/32"></textarea><p class="hint">These addresses are removed from target files and also passed to Nmap as an exclusion file.</p></div>
<div class="full"><label>Nmap command preview</label><textarea id="commandPreview" readonly placeholder="Choose your parameters, then generate the command preview."></textarea><div class="actions"><button class="button secondary" type="button" id="previewCommands">Generate command preview</button><button class="button secondary" type="button" id="copyCommands" disabled>Copy all commands</button></div><p class="hint">Commands use files inside the downloaded ZIP. Extract the package on Kali and run them from that folder.</p></div>
</div><div class="actions"><button class="button" type="submit">Certify & download package</button><span class="hint">Both profiles always include <code>-n</code>.</span></div><div id="packageStatus" class="status"></div></form></section>
<section id="analyze" class="panel">
<section id="analysis-history-panel" aria-labelledby="analysis-history-title">
  <h3 id="analysis-history-title">Previous Nmap scans</h3>
  <p class="hint">Reopen a retained Nmap analysis or select exactly two scans to compare hosts, ports, and service changes.</p>
  <div class="analysis-history-actions"><button type="button" id="analysisHistoryRefresh">Refresh history</button><button type="button" id="analysisCompare" disabled>Compare selected scans</button><span id="analysisHistoryStatus" class="analysis-history-muted" role="status" aria-live="polite"></span></div>
  <div id="analysisHistory" class="analysis-history-muted">Loading previous scans…</div>
  <div id="analysisOpenResult" class="analysis-history-results"></div>
  <div id="analysisCompareResult" class="analysis-history-results"></div>
</section>
<form id="xmlForm"><label>Nmap XML result</label><input id="xmlFile" type="file" accept=".xml,text/xml,application/xml" required><p class="hint">The original file and SHA-256 hash are preserved. Import checks completed run statistics and duplicate files.</p><div class="actions"><button class="button" type="submit">Import & analyze</button></div><div id="xmlStatus" class="status"></div><div id="results"></div></form></section>
</main><script>
const q=s=>document.querySelector(s), qa=s=>[...document.querySelectorAll(s)];
qa('.tab').forEach(b=>b.onclick=()=>{qa('.tab,.panel').forEach(x=>x.classList.remove('active'));b.classList.add('active');q('#'+b.dataset.target).classList.add('active')});const requestedTab=location.hash.slice(1);if(requestedTab){const requestedButton=q('.tab[data-target='+requestedTab+']');if(requestedButton)requestedButton.click()}
function addSegment(name='',targets=''){const d=document.createElement('div');d.className='segment';d.innerHTML=`<div class="row"><div><label>Segment name</label><input class="segName" required placeholder="Management" value="${name}"></div><button type="button" class="remove">Remove</button></div><label>Targets</label><textarea class="segTargets" required placeholder="192.168.1.0/24">${targets}</textarea>`;d.querySelector('.remove').onclick=()=>d.remove();q('#segments').appendChild(d)}
q('#addSegment').onclick=()=>addSegment();addSegment('Management','192.168.1.0/24');
q('#noStrikeMode').onchange=()=>q('#noStrikeBox').style.display=q('#noStrikeMode').value==='entered'?'block':'none';
function lines(v){return v.split(/[\n,]+/).map(x=>x.trim()).filter(Boolean)}
function esc(v){return String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
function osIdentity(h){const inference=h.os_inference;if(!inference)return esc(h.os||'Unknown');const evidence=(inference.evidence||[]).join(' · '),title=`Inferred OS · ${inference.confidence||'unspecified'} confidence${evidence?' · '+evidence:''}`;return`<span class="os-inferred" title="${esc(title)}">${esc(inference.family)} <span class="badge">inferred</span><span class="os-inferred-evidence">${esc(inference.confidence||'unspecified')} confidence${evidence?' · '+esc(evidence):''}</span></span>`}
function show(el,msg,error=false){el.className='status show'+(error?' error':'');el.textContent=msg}
function csvCell(v){return '"'+String(v??'').replace(/"/g,'""')+'"'}
function renderAnalysis(a){
 const outlierTotal=(a.os_groups||[]).reduce((n,g)=>n+g.outlying_ports.length,0);
 const options=(a.os_groups||[]).map(g=>`<option value="${esc(g.name)}">${esc(g.name)} (${g.host_count})</option>`).join('');
 const groups=(a.os_groups||[]).map(g=>`<section class="outlier-group" data-outlier-group="${esc(g.name)}"><h4>${esc(g.name)} · ${g.host_count} host${g.host_count===1?'':'s'}</h4>${g.host_count<2?'<p class="empty">At least two hosts in this group are needed to identify outliers.</p>':g.outlying_ports.length?`<div class="table-wrap" data-nct-table-mode="static"><table><thead><tr><th>Outlying port</th><th>Service</th><th>Seen on</th><th>Affected hosts</th></tr></thead><tbody>${g.outlying_ports.map(p=>`<tr><td><strong>${esc(p.port)}/${esc(p.protocol)}</strong></td><td>${esc(p.service)}${p.product?' · '+esc(p.product):''}</td><td>${p.host_count} of ${p.group_host_count} (${p.prevalence_percent}%)</td><td>${p.hosts.map(esc).join('<br>')||'—'}</td></tr>`).join('')}</tbody></table></div>`:'<p class="empty">No ports are statistical outliers in this group.</p>'}</section>`).join('');
 const rows=a.hosts.map((h,index)=>{const search=[h.ip,h.mac,h.vendor,h.os,h.os_family,h.os_generation,h.device_type,h.os_group,h.os_inference?.family,...(h.os_inference?.evidence||[]),...h.ports.flatMap(p=>[p.port,p.protocol,p.service,p.product,p.version])].join(' ').toLowerCase();const ports=h.ports.map(p=>`<span class="port-chip${p.outlier?' outlier':''}" title="Seen on ${p.group_port_host_count||0} of ${p.group_host_count||0} ${esc(h.os_group)} hosts">${esc(p.port)}/${esc(p.protocol)} ${esc(p.service)}${p.product?' · '+esc(p.product):''}${p.outlier?'<span class="outlier-tag">Outlier</span>':''}</span>`).join('')||'None reported';return `<tr class="host-row" data-index="${index}" data-group="${esc(h.os_group)}" data-search="${esc(search)}"><td>${esc(h.ip||'—')}</td><td>${esc(h.state)}</td><td>${esc(h.mac||'—')}<br>${esc(h.vendor||'')}</td><td>${osIdentity(h)}<br><span class="group-label">${esc(h.os_group)}</span><br><span class="hint">${esc(h.classification_basis)}</span></td><td>${ports}</td></tr>`}).join('');
 q('#results').innerHTML=`<div class="cards"><div class="card"><b id="visibleHosts">${a.host_count}</b>matching hosts</div><div class="card"><b>${a.up_count}</b>hosts up</div><div class="card"><b>${outlierTotal}</b>OS-group outlying ports</div></div><div class="filterbar"><div><label>Search results</label><input id="hostSearch" type="search" placeholder="IP, OS, vendor, service, product, or port"></div><div><label>OS / role group</label><select id="osFilter"><option value="">All OS groups</option>${options}</select></div><div class="full"><button type="button" class="button secondary" id="exportCsv">Export visible hosts to CSV</button></div></div><h3>Outlying ports by OS type</h3><p class="hint">A port is highlighted when it appears on only one host in a small peer group, or on no more than 20% of a larger group. Groups need at least two hosts.</p><div id="outlierGroups">${groups||'<p class="empty">No OS groups were detected.</p>'}</div><h3>Host inventory</h3><div class="table-wrap" data-nct-table-mode="static"><table><thead><tr><th>IP</th><th>State</th><th>MAC / vendor</th><th>OS / peer group</th><th>Open services</th></tr></thead><tbody id="hostRows">${rows}</tbody></table></div>`;
 const apply=()=>{const term=q('#hostSearch').value.trim().toLowerCase(),group=q('#osFilter').value;let visible=0;qa('.host-row').forEach(row=>{const showRow=(!group||row.dataset.group===group)&&(!term||row.dataset.search.includes(term));row.style.display=showRow?'':'none';if(showRow)visible++});q('#visibleHosts').textContent=visible;qa('.outlier-group').forEach(card=>card.style.display=(!group||card.dataset.outlierGroup===group)?'':'none')};
 q('#hostSearch').oninput=apply;q('#osFilter').onchange=apply;
 q('#exportCsv').onclick=()=>{const visible=qa('.host-row').filter(row=>row.style.display!=='none').map(row=>a.hosts[+row.dataset.index]);const header=['IP','State','MAC','Vendor','Detected OS','Inferred OS','Inference confidence','Inference evidence','OS family','OS generation','OS role group','Classification basis','Outlying ports','Open services'];const records=visible.map(h=>[h.ip,h.state,h.mac,h.vendor,h.os,h.os_inference?.family,h.os_inference?.confidence,(h.os_inference?.evidence||[]).join('; '),h.os_family,h.os_generation,h.os_group,h.classification_basis,h.ports.filter(p=>p.outlier).map(p=>`${p.port}/${p.protocol} ${p.service} (${p.group_port_host_count} of ${p.group_host_count} peers)`).join('; '),h.ports.map(p=>`${p.port}/${p.protocol} ${p.service}${p.product?' '+p.product:''}${p.version?' '+p.version:''}`).join('; ')]);const csv=[header,...records].map(row=>row.map(csvCell).join(',')).join('\r\n')+'\r\n';const blob=new Blob([csv],{type:'text/csv;charset=utf-8'}),link=document.createElement('a');link.href=URL.createObjectURL(blob);link.download='nmap-terrain-results-'+new Date().toISOString().slice(0,10)+'.csv';link.click();URL.revokeObjectURL(link.href)};
}
function campaignBody(){return{name:q('#campaign').value,profile:q('#profile').value,chunk_size:+q('#chunkSize').value,no_strike_mode:q('#noStrikeMode').value,no_strike:lines(q('#noStrike').value),terrain:qa('.segment').map(d=>({name:d.querySelector('.segName').value,targets:lines(d.querySelector('.segTargets').value)}))}}
q('#previewCommands').onclick=async()=>{const out=q('#commandPreview'),copy=q('#copyCommands');out.value='Generating and validating commands…';copy.disabled=true;try{const r=await fetch('/api/preview',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(campaignBody())});const x=await r.json();if(!r.ok)throw new Error(x.detail||'Command preview failed');out.value=x.copy_text;copy.disabled=false}catch(err){out.value='Error: '+err.message}};
q('#copyCommands').onclick=async()=>{const out=q('#commandPreview');out.focus();out.select();try{if(navigator.clipboard&&window.isSecureContext){await navigator.clipboard.writeText(out.value)}else{document.execCommand('copy')}q('#copyCommands').textContent='Copied';setTimeout(()=>q('#copyCommands').textContent='Copy all commands',1400)}catch(err){q('#copyCommands').textContent='Select and copy manually'}};
q('#campaignForm').onsubmit=async e=>{e.preventDefault();const st=q('#packageStatus');show(st,'Building and certifying the package…');try{const r=await fetch('/api/packages',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(campaignBody())});if(!r.ok){const x=await r.json();throw new Error(x.detail||'Package generation failed')}const serverCopy=r.headers.get('x-server-package')||'';const blob=await r.blob();const a=document.createElement('a');a.href=URL.createObjectURL(blob);const cd=r.headers.get('content-disposition')||'';a.download=(cd.match(/filename="([^"]+)"/)||[])[1]||'nmap-package.zip';a.click();URL.revokeObjectURL(a.href);show(st,'Package certified and downloaded. A runnable copy is also saved on PythonTool at '+serverCopy+'.')}catch(err){show(st,err.message,true)}};
q('#xmlForm').onsubmit=async e=>{e.preventDefault();const st=q('#xmlStatus'),out=q('#results'),f=q('#xmlFile').files[0];show(st,'Preserving and analyzing the original XML…');out.innerHTML='';try{const fd=new FormData();fd.append('file',f);const r=await fetch('/api/import',{method:'POST',body:fd});const x=await r.json();if(!r.ok)throw new Error(x.detail||'Import failed');const a=x.analysis;show(st,(x.duplicate?'Duplicate recognized. ':'Original preserved. ')+`SHA-256: ${x.sha256}`);renderAnalysis(a)}catch(err){show(st,err.message,true)}};
</script><script>
const analysisHistoryEsc = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let analysisHistoryItems = [];
function analysisHistorySetStatus(message, kind='') { const node=document.getElementById('analysisHistoryStatus'); if(node){node.textContent=message;node.className=kind ? `analysis-history-${kind}` : 'analysis-history-muted';} }
function analysisHistoryPortLabel(port) { return `${port.port ?? '—'}/${port.protocol ?? '—'}${port.service ? ` · ${port.service}` : ''}${port.product ? ` · ${port.product}` : ''}${port.version ? ` ${port.version}` : ''}`; }
function analysisHistoryHostLabel(host) { return host.hostname || host.name || host.ip || 'Unnamed host'; }
function renderAnalysisHistory() {
  const target=document.getElementById('analysisHistory');
  if(!analysisHistoryItems.length){target.innerHTML='<div class="analysis-history-muted">No imported Nmap scans have been retained.</div>';document.getElementById('analysisCompare').disabled=true;return;}
  target.innerHTML=`<table class="analysis-history-table"><thead><tr><th>Select</th><th>File</th><th>Imported</th><th>Hosts</th><th>Actions</th></tr></thead><tbody>${analysisHistoryItems.map(item=>`<tr><td><input type="checkbox" data-analysis-select="${analysisHistoryEsc(item.sha256)}" aria-label="Select ${analysisHistoryEsc(item.filename)} for comparison"></td><td>${analysisHistoryEsc(item.filename)}<br><span class="analysis-history-muted">${analysisHistoryEsc(item.sha256.slice(0,12))}…</span></td><td>${analysisHistoryEsc(item.imported_at)}</td><td>${Number(item.summary?.up_count ?? item.summary?.host_count ?? 0).toLocaleString()} up · ${Number(item.summary?.host_count ?? 0).toLocaleString()} parsed</td><td><button type="button" data-analysis-open="${analysisHistoryEsc(item.sha256)}">Open and analyze</button></td></tr>`).join('')}</tbody></table>`;
  document.querySelectorAll('[data-analysis-select]').forEach(box=>box.onchange=()=>{document.getElementById('analysisCompare').disabled=document.querySelectorAll('[data-analysis-select]:checked').length!==2;});
  document.querySelectorAll('[data-analysis-open]').forEach(button=>button.onclick=()=>openAnalysisHistory(button.dataset.analysisOpen));
}
async function loadAnalysisHistory(){analysisHistorySetStatus('Loading…');try{const response=await fetch('/api/imports?limit=100');const data=await response.json();if(!response.ok)throw new Error(data.detail||'History request failed');analysisHistoryItems=data||[];renderAnalysisHistory();analysisHistorySetStatus(`${analysisHistoryItems.length} retained scan${analysisHistoryItems.length===1?'':'s'}`,'good');}catch(error){document.getElementById('analysisHistory').innerHTML=`<div class="analysis-history-warning">${analysisHistoryEsc(error.message)}</div>`;analysisHistorySetStatus('Unavailable','warning');}}
async function openAnalysisHistory(sha256){const target=document.getElementById('analysisOpenResult');target.innerHTML='<span class="analysis-history-muted">Opening analysis…</span>';try{const response=await fetch(`/api/imports/${encodeURIComponent(sha256)}`);const item=await response.json();if(!response.ok)throw new Error(item.detail||'Analysis could not be opened');const analysis=item.analysis||{};const hosts=analysis.hosts||[];target.innerHTML=`<h3>${analysisHistoryEsc(item.filename)}</h3><div class="analysis-history-muted">Imported ${analysisHistoryEsc(item.imported_at)} · ${hosts.length} parsed host${hosts.length===1?'':'s'} · ${Number(analysis.up_count||0)} up</div><ul>${hosts.map(host=>`<li><strong>${analysisHistoryEsc(analysisHistoryHostLabel(host))}</strong>${host.ip&&host.ip!==analysisHistoryHostLabel(host)?` <code>${analysisHistoryEsc(host.ip)}</code>`:''}${(host.ports||[]).length?`<br><span class="analysis-history-muted">${host.ports.map(analysisHistoryPortLabel).map(analysisHistoryEsc).join(' · ')}</span>`:''}</li>`).join('')||'<li class="analysis-history-muted">No parsed hosts in this result.</li>'}</ul>`;target.scrollIntoView({behavior:'smooth',block:'nearest'});}catch(error){target.innerHTML=`<span class="analysis-history-warning">${analysisHistoryEsc(error.message)}</span>`;}}
async function compareAnalysisHistory(){const selected=[...document.querySelectorAll('[data-analysis-select]:checked')].map(box=>box.dataset.analysisSelect);if(selected.length!==2){analysisHistorySetStatus('Select exactly two scans.','warning');return;}const target=document.getElementById('analysisCompareResult');target.innerHTML='<span class="analysis-history-muted">Comparing selected scans…</span>';try{const response=await fetch(`/api/imports/compare?first=${encodeURIComponent(selected[0])}&second=${encodeURIComponent(selected[1])}`);const result=await response.json();if(!response.ok)throw new Error(result.detail||'Comparison failed');const summary=result.summary||{};const row=(title,items,render)=>items.length?`<h4>${title} (${items.length})</h4><ul>${items.map(render).join('')}</ul>`:'';target.innerHTML=`<h3>Scan comparison</h3><div class="analysis-history-muted">${analysisHistoryEsc(result.before.filename)} → ${analysisHistoryEsc(result.after.filename)}</div><p class="analysis-history-muted">${summary.hosts_changed||0} changed · ${summary.hosts_not_assessed||0} hosts not assessed</p>${row('Hosts not assessed',result.hosts_not_assessed||[],host=>`<li>${analysisHistoryEsc(host.ip||host.key)} · ${analysisHistoryEsc(host.observed_side==='before'?result.before.filename:result.after.filename)} only ${(host.evidence?.sources||[]).map(source=>`<a href="${analysisHistoryEsc(source.url)}" target="_blank" rel="noopener">Original XML</a>`).join(' ')}</li>`)}${row('Hosts changed',result.hosts_changed||[],host=>`<li><strong>${analysisHistoryEsc(host.ip||host.key)}</strong>${host.added_ports?.length?` · added: ${host.added_ports.map(analysisHistoryPortLabel).map(analysisHistoryEsc).join(', ')}`:''}${host.removed_ports?.length?` · removed: ${host.removed_ports.map(analysisHistoryPortLabel).map(analysisHistoryEsc).join(', ')}`:''}${host.service_changes?.length?` · service changes: ${host.service_changes.length}`:''}${Object.keys(host.identity_changes||{}).length?` · identity changes: ${Object.keys(host.identity_changes).join(', ')}`:''}</li>`)}${!summary.hosts_not_assessed&&!summary.hosts_added&&!summary.hosts_removed&&!summary.hosts_changed?'<p class="analysis-history-good">No host, port, service, or identity changes were detected.</p>':''}`;target.scrollIntoView({behavior:'smooth',block:'nearest'});}catch(error){target.innerHTML=`<span class="analysis-history-warning">${analysisHistoryEsc(error.message)}</span>`;}}
document.getElementById('analysisHistoryRefresh')?.addEventListener('click',loadAnalysisHistory);document.getElementById('analysisCompare')?.addEventListener('click',compareAnalysisHistory);loadAnalysisHistory();
</script></body></html>'''


@app.get("/", response_class=RedirectResponse)
def index() -> RedirectResponse:
    return RedirectResponse("/settings/mission-environment", status_code=303)

@app.get('/operator')
def operator():
    return operator_page()

@app.get('/scans')
def scans():
    return operator_page()

@app.get('/analysis')
def analysis(request: Request):
    return viewing_page(analysis_page(), DB_PATH, request.state.analyst)

@app.get('/hostnames')
def hostnames():
    return hostname_page()

@app.get('/device-config')
def device_config():
    return device_config_page()

@app.get('/device-analysis')
def device_analysis():
    return device_analysis_page()

@app.get('/hunting')
def hunting(request: Request):
    return viewing_page(hunting_page(), DB_PATH, request.state.analyst)

@app.get('/reachability')
def reachability():
    return reachability_page()

from app.network_map import build_topology as build_map_topology, router as network_map_router
from app.network_map_ui import network_map_page
from app.map_link_reviews import LinkReview, review_connection, review_history
from app.map_interface_scopes import InterfaceReview, interface_history, review_interface
from app.map_capture_evidence import (
    Placement, SessionComparison, capture_placements, compare_capture_sessions, save_capture_placement,
    TrafficComparison, TrafficPlacement, read_comparison_traffic, read_placement_traffic,
)
app.include_router(network_map_router)


@app.get("/api/network-map/link-reviews")
def map_link_history(link_key: str = Query(pattern="^[a-f0-9]{64}$")) -> list[dict]:
    return review_history(DB_PATH, link_key)


@app.post("/api/network-map/link-reviews")
def map_review_link(payload: LinkReview, request: Request) -> dict:
    from app.network_map import build_topology

    actor = require_saved_analysis_operator(request)
    origin = request.headers.get("origin")
    if origin and origin.rstrip("/").split("://", 1)[-1] != request.headers.get("host"):
        raise HTTPException(status_code=403, detail="Cross-origin changes are not allowed")
    try:
        return review_connection(DB_PATH, build_topology, payload, actor, request.cookies.get(SESSION_COOKIE))
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except (ValueError, NetworkEvidenceSourceChanged, EvidenceRetirementError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.get("/api/network-map/interface-scopes")
def map_interface_history(request: Request, key: str = Query(pattern="^[a-f0-9]{64}$")) -> list[dict]:
    require_saved_analysis_operator(request)
    return interface_history(DB_PATH, key)


@app.post("/api/network-map/interface-scopes")
def map_review_interface(payload: InterfaceReview, request: Request) -> dict:
    from app.network_map import build_topology

    actor = require_saved_analysis_operator(request)
    origin = request.headers.get("origin")
    if origin and origin.rstrip("/").split("://", 1)[-1] != request.headers.get("host"):
        raise HTTPException(status_code=403, detail="Cross-origin changes are not allowed")
    try:
        return review_interface(DB_PATH, CONFIG_DIR, build_topology, payload, actor, request.cookies.get(SESSION_COOKIE))
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except (ValueError, NetworkEvidenceSourceChanged, EvidenceRetirementError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.get("/api/network-map/capture-placements")
def map_capture_placements(scope_id: str | None = Query(default=None, max_length=100)) -> dict:
    try:
        placements, has_more = capture_placements(DB_PATH, scope_id)
        return {"placements": placements, "has_more": has_more}
    except EvidenceRetirementError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@app.post("/api/network-map/capture-placements")
def map_save_capture_placement(payload: Placement, request: Request) -> dict:
    actor = require_network_scope_admin(request)
    try:
        return save_capture_placement(DB_PATH, payload, actor, session_token=request.cookies.get(SESSION_COOKIE))
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except (ValueError, LookupError, OSError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.post("/api/network-map/compare-captures")
def map_compare_captures(payload: SessionComparison) -> dict:
    try:
        return compare_capture_sessions(DB_PATH, payload)
    except (ValueError, LookupError, OSError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.get("/network-map")
def network_map(request: Request):
    return viewing_page(network_map_page(), DB_PATH, request.state.analyst)


_map_traffic_selection = TypeAdapter(Annotated[
    TrafficPlacement | TrafficComparison, Field(discriminator="kind"),
])


@app.get("/network-map/traffic", response_class=HTMLResponse)
def map_connection_traffic(request: Request, selection: str = Query(default="", max_length=4096)) -> HTMLResponse:
    try:
        selected = _map_traffic_selection.validate_json(selection)
    except ValidationError:
        return connection_traffic_page(None, status_code=400)
    try:
        if isinstance(selected, TrafficPlacement):
            def revalidate(db: sqlite3.Connection) -> None:
                if auth_enabled():
                    identity = session_identity(DB_PATH, request.cookies.get(SESSION_COOKIE), connection=db)
                    if not identity or identity != request.state.analyst:
                        raise ValueError("Access changed while opening this connection.")
                if _retirement_projection_hold(request) is not None:
                    raise ValueError("Protected evidence state is unavailable.")

            traffic = read_placement_traffic(
                DB_PATH, selected, topology=build_map_topology, revalidate=revalidate,
            )
        else:
            traffic = read_comparison_traffic(DB_PATH, selected)
    except (ValueError, LookupError, OSError, sqlite3.Error,
            NetworkEvidenceSourceChanged, NetworkEvidenceCacheLimitExceeded):
        return connection_traffic_page(None, status_code=409)
    return connection_traffic_page(traffic)
