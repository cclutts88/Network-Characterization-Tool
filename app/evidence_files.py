"""Recorded source files for active library encounters, independent of display names.

Keys identify file roles within one encounter. They are navigation metadata,
never permission to read an artifact or proof that its contents are intact.
"""
from pathlib import Path

from app.device_collection_authority import PFSENSE_STATE_UPLOAD


FILE_FORMATS = {
    "pcap": "PCAP",
    "xml": "Nmap XML",
    "json": "JSON",
    "config": "Device configuration",
    "state": "Device state",
    "csv": "CSV",
    "other": "Other",
}

# Only original evidence. Administrative manifests, run inputs and logs
# must not cause every source to match JSON or Other.
SCAN_FILES = {
    "xml": ("xml", "Analysis-ready scan (XML)"),
    "tcp_xml": ("xml", "TCP scan (XML)"),
    "udp_xml": ("xml", "UDP scan (XML)"),
    "discovery_xml": ("xml", "Discovery scan (XML)"),
    "pcap": ("pcap", "Packet capture (PCAP)"),
    "discovery_pcap": ("pcap", "Discovery capture (PCAP)"),
}


def format_keys(file_format: str) -> list[str]:
    """Include separate scan files in a single format match."""
    if file_format not in FILE_FORMATS:
        raise ValueError("Choose a supported file format")
    return [file_format] + [
        key for key, (fmt, _) in SCAN_FILES.items()
        if fmt == file_format and key != fmt
    ]


def formats_for(keys: list[str]) -> list[str]:
    return list(dict.fromkeys(
        SCAN_FILES[key][0] if key in SCAN_FILES else key
        for key in keys if key in SCAN_FILES or key in FILE_FORMATS
    ))


def _retained(path: Path) -> bool:
    try:
        return not path.is_symlink() and path.is_file() and path.stat().st_size > 0
    except OSError:
        return False


def hostname_files(directory: Path, manifest: dict) -> list[str]:
    keys = []
    name = manifest.get("stored_name")
    if (isinstance(name, str) and name and Path(name).name == name
            and name != "manifest.json" and "\x00" not in name and _retained(directory / name)):
        suffix = Path(str(manifest.get("filename") or name)).suffix.lower()
        keys.append("json" if manifest.get("arkime_dns") or suffix == ".json"
                    else "csv" if suffix == ".csv" else "other")
    if manifest.get("accountability_filename") and _retained(directory / "accountability.pcap"):
        keys.append("pcap")
    return keys


def device_files(directory: Path, manifest: dict) -> list[str]:
    """Called only during device index rebuild or publication, never per catalog GET."""
    from app.device_configs import _configuration_source_names

    keys = []
    operation = manifest.get("operation")
    status = manifest.get("status")
    if operation == PFSENSE_STATE_UPLOAD and status == "retained":
        category = "state"
    elif (operation == "manual_upload" and status == "uploaded") or (
        operation in ("configuration_pull", "interactive_configuration_pull")
        and status == "completed"
    ):
        category = "config"
    else:
        category = None
    if category:
        for name in _configuration_source_names(directory):
            if category == "state" and not name.startswith("uploaded-"):
                continue
            if _retained(directory / name):
                keys.append(category)
                # A retained upload can also be found by its recorded format.
                if name.startswith("uploaded-"):
                    # Stored names can be truncated before the original suffix.
                    original = manifest.get("source_filename")
                    suffix = Path(original if isinstance(original, str) and original else name).suffix.lower()
                    if suffix in (".json", ".csv"):
                        keys.append(suffix[1:])
                break
    capture = directory / "accountability.pcap"
    receipt = manifest.get("accountability_capture")
    # Legacy navigation only. Never grant authority or rescan a PCAP on listing.
    if _retained(capture) and (
        (receipt is None and capture.stat().st_size > 40)
        or (isinstance(receipt, dict) and receipt.get("status") == "validated")
    ):
        keys.append("pcap")
    return keys
