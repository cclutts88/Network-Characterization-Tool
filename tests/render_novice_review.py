"""Render current templates for the offline browser check.

From the repository root, use a new empty directory and a local Playwright install.
    python tests/render_novice_review.py <output-dir>
    node tests/novice_review_browser.cjs <output-dir>
"""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.evidence_retirement_ui import retirement_script
from app.evidence_library_ui import evidence_library_page
from app.update_ui import console_page, updates_page
from app.analysis_ui import analysis_page
from app.arkime_ui import arkime_page
from app.hostname_ui import hostname_page
from app.hunting_ui import hunting_page
from app.how_nct_works_ui import how_nct_works_page
from app.network_map_ui import network_map_page
from app.device_analysis_ui import device_analysis_page
from app.device_ui import device_config_page
from app.mission_environment_ui import mission_environment_page
from app.reachability_ui import reachability_page
from app.scan_references_ui import scan_references_script
from app.session_ui import analyst_admin_page, session_script
from app.ui import operator_page
from app.viewing_scope_ui import render_viewing_page


def render(root: Path) -> None:
    root.mkdir(exist_ok=True)
    for name, view in {
        "recovery": console_page,
        "updates": updates_page,
        "retirement": retirement_script,
        "library": evidence_library_page,
        "analysis": analysis_page,
        "scans": operator_page,
        "accounts": analyst_admin_page,
        "help": how_nct_works_page,
        "assigned-help": lambda: how_nct_works_page(assigned=True),
        "session": session_script,
        "references": scan_references_script,
        "arkime": arkime_page,
        "hostnames": hostname_page,
        "hunting": hunting_page,
        "map": network_map_page,
        "mission": mission_environment_page,
        "device": device_analysis_page,
        "reachability": reachability_page,
        "configuration": device_config_page,
    }.items():
        page = view()
        (root / name).write_bytes(page.body)
        if name in ("analysis", "arkime", "map", "hunting"):
            context = {"owner": "Analyst", "active": "lab", "collection": "Range",
                       "scopes": [["lab", "Range", 1], ["dev", "Development", 1],
                                  ["old", "Retired lab", 0]]}
            (root / ("view-" + name)).write_bytes(render_viewing_page(page, context).body)


if __name__ == "__main__":
    render(Path(sys.argv[1]))
