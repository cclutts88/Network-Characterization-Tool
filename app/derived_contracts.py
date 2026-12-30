"""Trusted calculation contracts shared by reusable adapters and status readers."""
from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Mapping

from app.device_limits import (
    MAX_RESPONSE_OUTPUT_CHARS,
    MAX_SUMMARY_ITEMS,
    MAX_SUMMARY_TEXT_BYTES,
)


@dataclass(frozen=True)
class DerivedResultContract:
    family: str
    label: str
    analysis_version: str
    payload_schema_version: int
    parameters: Mapping[str, object]
    input_kinds: Mapping[str, tuple[str, ...]]
    identity_patterns: Mapping[str, str] | None = None


DEVICE_INTERFACE_EXTRACTOR = "device-interface-addresses:2"
INTERFACE_RECHECK = DerivedResultContract(
    family="scoped_interface_recheck",
    label="Saved interface recheck",
    analysis_version=DEVICE_INTERFACE_EXTRACTOR,
    payload_schema_version=1,
    parameters=MappingProxyType({}),
    input_kinds=MappingProxyType({"configuration": ("artifact_sha256",)}),
    identity_patterns=MappingProxyType({
        "assessment_id": r"device_assessment_[0-9a-f]{64}",
        "assignment_id": r"device_assignment_[0-9a-f]{32}",
        "scope_id": r"scope_[0-9a-f]{32}",
    }),
)


NMAP_BASE_ANALYSIS_FAMILY = "nmap_base_analysis"
NMAP_BASE_ANALYSIS_VERSION = "nmap-base-analysis:2"
NMAP_BASE_PAYLOAD_SCHEMA_VERSION = 1
NMAP_BASE_PARAMETERS = MappingProxyType({
    "parser": "nct.parse_xml",
    "coverage_presence_os_inference_contract": 1,
})

NMAP_TOPOLOGY_FAMILY = "nmap_topology_hosts"
NMAP_TOPOLOGY_VERSION = "nmap-topology-hosts:1"
NMAP_TOPOLOGY_PAYLOAD_SCHEMA_VERSION = 1
NMAP_TOPOLOGY_PARAMETERS = MappingProxyType({
    "parser": "nct.network_map.parse_nmap_xml",
    "legacy_topology_contract": 1,
})

DEVICE_SUMMARY_FAMILY = "device_collection_summary"
LEGACY_DEVICE_SUMMARY_VERSION = "device-collection-summary:1"
LEGACY_DEVICE_SUMMARY_SCHEMA_VERSION = 1
LEGACY_DEVICE_SUMMARY_PARAMETERS = MappingProxyType({
    "snapshot_contract": 1,
    "configuration_selection": "sorted-uploaded_then_sorted-collected_then-stdout",
    "raw_selection": "stdout_then_configuration-order",
    "utf8_errors": "replace",
    "max_summary_text_bytes": MAX_SUMMARY_TEXT_BYTES,
    "max_history_text_chars": MAX_RESPONSE_OUTPUT_CHARS,
    "max_summary_items": MAX_SUMMARY_ITEMS,
    "parser_bundle": "device-summary-parsers:1",
})
PREVIOUS_DEVICE_SUMMARY_VERSION = "device-collection-summary:2"
PREVIOUS_DEVICE_SUMMARY_SCHEMA_VERSION = 2
PREVIOUS_DEVICE_SUMMARY_PARAMETERS = MappingProxyType({
    "snapshot_contract": 1,
    "configuration_selection": "sorted-uploaded_then_sorted-collected_then-stdout",
    "raw_selection": "stdout_then_configuration-order",
    "utf8_errors": "replace",
    "max_summary_text_bytes": MAX_SUMMARY_TEXT_BYTES,
    "max_history_text_chars": MAX_RESPONSE_OUTPUT_CHARS,
    "max_summary_items": MAX_SUMMARY_ITEMS,
    "parser_bundle": "device-summary-parsers:2",
    "command_history_contract": 2,
})
DEVICE_SUMMARY_VERSION = "device-collection-summary:3"
DEVICE_SUMMARY_SCHEMA_VERSION = 2
DEVICE_SUMMARY_PARAMETERS = MappingProxyType({
    **PREVIOUS_DEVICE_SUMMARY_PARAMETERS,
    "parser_bundle": "device-summary-parsers:3",
})

SEARCHSPLOIT_CANDIDATES_FAMILY = "nmap_searchsploit_candidates"
SEARCHSPLOIT_CANDIDATES_VERSION = "nmap-searchsploit-candidates:1"
SEARCHSPLOIT_CANDIDATES_SCHEMA_VERSION = 1
SEARCHSPLOIT_CANDIDATES_PARAMETERS = MappingProxyType({
    "matching_contract": 1,
    "query_source": "retained_nmap_product_version_fingerprints",
    "max_distinct_queries": 40,
    "max_candidates_per_query": 25,
})

ARKIME_STREAM_HISTORY_FAMILY = "arkime_stream_history"
ARKIME_STREAM_HISTORY_VERSION = "arkime-stream-history:1"
ARKIME_STREAM_HISTORY_SCHEMA_VERSION = 1
ARKIME_STREAM_HISTORY_PARAMETERS = MappingProxyType({
    "record_identity": "dataset_id+source_node+session_id",
    "semantic_comparison": "arkime-retained-session:1",
    "path_grouping": "source+destination+transport+destination_port",
    "capture_declaration_controls_eligibility": False,
})


SUPPORTED_DERIVED_RESULT_CONTRACTS = MappingProxyType({
    INTERFACE_RECHECK.family: INTERFACE_RECHECK,
    NMAP_BASE_ANALYSIS_FAMILY: DerivedResultContract(
        family=NMAP_BASE_ANALYSIS_FAMILY,
        label="Nmap analysis",
        analysis_version=NMAP_BASE_ANALYSIS_VERSION,
        payload_schema_version=NMAP_BASE_PAYLOAD_SCHEMA_VERSION,
        parameters=NMAP_BASE_PARAMETERS,
        input_kinds=MappingProxyType({"nmap_xml": ("artifact_sha256",)}),
    ),
    NMAP_TOPOLOGY_FAMILY: DerivedResultContract(
        family=NMAP_TOPOLOGY_FAMILY,
        label="Nmap topology",
        analysis_version=NMAP_TOPOLOGY_VERSION,
        payload_schema_version=NMAP_TOPOLOGY_PAYLOAD_SCHEMA_VERSION,
        parameters=NMAP_TOPOLOGY_PARAMETERS,
        input_kinds=MappingProxyType({"nmap_xml": ("artifact_sha256",)}),
    ),
    DEVICE_SUMMARY_FAMILY: DerivedResultContract(
        family=DEVICE_SUMMARY_FAMILY,
        label="Device summary",
        analysis_version=DEVICE_SUMMARY_VERSION,
        payload_schema_version=DEVICE_SUMMARY_SCHEMA_VERSION,
        parameters=DEVICE_SUMMARY_PARAMETERS,
        input_kinds=MappingProxyType({
            "configuration": ("artifact_sha256",),
            "raw_output": ("artifact_sha256",),
            "command_history": (
                "artifact_sha256", "embedded_config_section", "absence_descriptor",
            ),
            "manifest_semantics": ("canonical_json_sha256",),
            "selection_shape": ("canonical_json_sha256",),
        }),
    ),
    SEARCHSPLOIT_CANDIDATES_FAMILY: DerivedResultContract(
        family=SEARCHSPLOIT_CANDIDATES_FAMILY,
        label="Offline CVE candidate assessment",
        analysis_version=SEARCHSPLOIT_CANDIDATES_VERSION,
        payload_schema_version=SEARCHSPLOIT_CANDIDATES_SCHEMA_VERSION,
        parameters=SEARCHSPLOIT_CANDIDATES_PARAMETERS,
        input_kinds=MappingProxyType({
            "nmap_xml": ("artifact_sha256",),
            "offline_dataset": ("searchsploit_dataset_sha256",),
        }),
    ),
    ARKIME_STREAM_HISTORY_FAMILY: DerivedResultContract(
        family=ARKIME_STREAM_HISTORY_FAMILY,
        label="Arkime automatic-stream communication history",
        analysis_version=ARKIME_STREAM_HISTORY_VERSION,
        payload_schema_version=ARKIME_STREAM_HISTORY_SCHEMA_VERSION,
        parameters=ARKIME_STREAM_HISTORY_PARAMETERS,
        input_kinds=MappingProxyType({
            "stream_manifest": ("canonical_json_sha256",),
        }),
    ),
})
