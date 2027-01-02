from fastapi.testclient import TestClient

from app.how_nct_works_ui import how_nct_works_page
from app.shell_ui import SHELL_SCRIPT


def test_retention_preview_is_admin_guidance():
    full = how_nct_works_page().body.decode()
    assert "Preview retention" in full and "zero days old" in full
    assert "Preview retention" not in how_nct_works_page(assigned=True).body.decode()
    assert "selector:'#retentionCheck'" in SHELL_SCRIPT
    assert "Packet times show when the traffic was observed" in SHELL_SCRIPT


def test_update_guide_distinguishes_rollback_from_machine_loss():
    full = how_nct_works_page().body.decode()
    assigned = how_nct_works_page(assigned=True).body.decode()
    assert "verifies a local rollback copy before replacing the application" in full
    assert "NCT can run without an external backup" in full
    assert "protection and retirement histories against a separately held record" in full
    assert "losing the host, you need a verified copy stored elsewhere" in full
    assert "verifies a local rollback copy before replacing the application" not in assigned
    hint = SHELL_SCRIPT.split("const recoveryHint=", 1)[1].splitlines()[0]
    assert "The update backup stays on this host" in hint
    assert "keeps later evidence separately" in hint
    tutorial = SHELL_SCRIPT.split("recovery_handoff:{", 1)[1].split("]}", 1)[0]
    assert "verifies a local rollback copy" in tutorial
    assert "does not create an external backup" in tutorial


def test_scan_limit_preview_explains_saved_work_and_holds():
    full = how_nct_works_page().body.decode()
    assert "keep Nmap paused during the first upgrade" in full
    assert "It does not approve any ranges" in full
    assert "Preview scan limits" in full and "cannot release a hold" in full
    assert "Save comparison only" in full and "Check latest saved review" in full
    assert "A match describes the last check only" in SHELL_SCRIPT
    assert "Keep exclusions in the separate Global No-Strike list" in SHELL_SCRIPT
    assert "A schedule and its prepared run may have different targets" in SHELL_SCRIPT


def test_help_starts_with_available_actions():
    assigned = how_nct_works_page(assigned=True).body.decode()
    full = how_nct_works_page().body.decode()
    assert assigned.index("Start in My workspace") < assigned.index("Viewing evidence")
    assert "expand Same configuration" in full and "newest 300" not in full
    assert "Expand Same configuration" in SHELL_SCRIPT
    details = SHELL_SCRIPT.split("'Review selected Map details'", 1)[1].split("']", 1)[0]
    assert "Open full details" in full and "Under Evidence, compare the same IP in the same scope" in details
    assert "Expand Same configuration" in details and "An unknown time cannot settle" in details
    assert "Guided Setup" not in assigned and "Manage custom roles" not in assigned
    username = SHELL_SCRIPT.split("id:'device-username'", 1)[1].split("dataUse:", 1)[0]
    assert "Preview requires a username but no password" in username and "Cancel and close SSH" in username
    assert "one-time password" not in username.lower()
    assert "A blank name" in SHELL_SCRIPT and "Mixed observations" in SHELL_SCRIPT and "Mixed observations" in full
    assert "reviewed scan or later evidence" in full
    assert "each reviewed name against the scans for that service" in full
    assert "reviewed name belongs to a different scan" in SHELL_SCRIPT
    assert "My workspace help" in SHELL_SCRIPT
    for text in (assigned, full):
        assert "Export this page saves the displayed hosts" in text
        assert "Protect copies already saved" in text
        assert "After a restart or restore, verify again" in text
        assert "<summary>Access · Who handles each step?</summary><div>" in text
        assert "receipt ID" in text and "even when no name has been approved" in text
    assert "After a restore" in full and "File modification time" in full
    assert "matching protected key from outside" in full and "matching protected key" not in assigned
    assert "After a restore in How NCT Works" in SHELL_SCRIPT
    recovery = full.split("<summary>After a restore", 1)[1].split("</details>", 1)[0]
    assert "latest hold or release" in recovery and "older builds" in recovery
    assert "checksum and decision count kept separately" in recovery
    assert "stop and keep both copies" in recovery
    assert "this installation and database" in recovery and "grants no access" in recovery
    assert "Check retirement history too" in recovery
    assert "receipt protection and saved accounts" in recovery and "receipt protection and saved accounts" in SHELL_SCRIPT
    assert "Save the original Arkime response" in SHELL_SCRIPT
    assert "Save just this page as JSON" in SHELL_SCRIPT
    assert "Start SSH and collect" not in assigned and "What each permission allows" in assigned
    assert "Follow the outlined control. Minimize the tutorial panel" in full
    assert full.index("Find a walkthrough") < full.index("Manage custom roles")
    for text in (assigned, full):
        assert text.count("Scoped Nmap · Review one Saved Network") == 1
        assert "Verify your own NCT password" in text and "__WORKSPACE_STEPS__" not in text
        assert "Cancel if the preview is empty" in text
        assert "Complete means the pull finished" in text
        assert "give them the scope, address and run ID" in text
        assert "short run ID in the confirmation" in text
        assert "original role label" in text
        assert "Do not approve again" in text
        for step in ("Two reports, one ready", "Example · Partial result", "No approved hostname",
                     "Assign role", "Observation only", "Who handles each step?"):
            assert step in text
    assert "Select a file name to download the original" in SHELL_SCRIPT
    assert "before linking a role with scan access" in full
    assert "Test a firewall change without a route change" in full
    assert "first save any personal limits" in SHELL_SCRIPT
    assert "Firewall only" in SHELL_SCRIPT and "vlan == 10" in SHELL_SCRIPT
    assert "Hunt and Reach" in full and "['Hunt and Reach',['review_hunt','reach_review']]" in SHELL_SCRIPT
    for text in ("Device password required", "Check the SSH request", "Cancel and close SSH", "Check stop status"):
        assert text in full and text in SHELL_SCRIPT


def test_custom_role_instructions():
    html = how_nct_works_page().body.decode()
    for label in ("Manage custom roles", "Save as role", "Include future scopes",
                  "Preview changes", "Stop future access", "Before and after", "Recent role changes",
                  "Keep editing", "Discard changes"):
        assert label in html and label in SHELL_SCRIPT
    assert "['Account administration',['individual_access','custom_roles']]" in SHELL_SCRIPT
    assert "Include future scopes starts checked" in html


def test_recovery_startup_guidance():
    html = how_nct_works_page().body.decode()
    assert "checks the build and health, then checks readiness" in html


def test_guide_explains_source_dates_scope_and_gaps():
    html = how_nct_works_page().body.decode()
    for phrase in ("each scan shows its own completion time", "not recorded",
                   "a gap alone does not count as a changed address",
                   "assigned scope is a separate review", "expand the headings",
                   "side guide fills the available height", "in narrow windows, use dock"):
        assert phrase in html.lower()


def test_arkime_handoff_distinguishes_saved_rows_from_live_requests():
    html = how_nct_works_page().body.decode()
    for phrase in ("Take a Saved Session to Map", "Read Arkime Windows and Traffic",
                   "Show session receipts", "Open saved session", "Use saved session on Map",
                   "Retry same window", "Download exact source"):
        assert phrase in html and phrase in SHELL_SCRIPT
    assert "Import time comes from the NCT host clock" in html
    assert "browser local time" in html
    assert "Retry same window contacts Arkime again" in html
    assert "Opening details does not save your layout" in html
    assert "checks the same selection once more" in html
    assert "Nothing is saved by following a link" in html


def test_tutorial_topics_match_the_guide_and_explain_upload_destinations():
    html = how_nct_works_page().body.decode()
    assert "Guided Setup &amp; Tutorials" in html
    for title in ("Hostname evidence", "Arkime sessions and DNS", "Import a Hostname List",
                  "Check and Upload DHCP or DNS Evidence", "Pull DNS Details for a Saved Session"):
        assert title in html and title in SHELL_SCRIPT
    assert "expand Unscoped legacy names" in html
    assert "A shared hardware address cannot move a decision" in html
    assert "Multiple answers in one session are one source" in html


def test_live_host_inventory_guide_separates_marker_and_manual_review():
    html = how_nct_works_page().body.decode()
    for phrase in (
        "Live updates check retained evidence every 30 seconds",
        "advisory flag never starts a scan or login",
        "enabled exact /32 device entry, no Global No-Strike match",
        "Withdraw approval removes the flag",
        "Keep pending pauses verification only",
        "Inventory names do not change original evidence",
        "There is no automatic acceptance",
    ):
        assert phrase in html
    assert "Advance 1 hour" not in html


def test_update_sign_in_guide_explains_wait_and_uncertain_result():
    html = how_nct_works_page().body.decode()
    assert "password field clears after submission; this alone does not mean success or failure" in html
    assert "activity bar remain visible while the account check and final restart run" in html
    assert "check the current saved status before trying again" in html
    assert "checks the saved result without repeating sign-in or Apply" in html
    assert "Only enter the password again if Recovery still requests sign-in" in html
    assert "reopen NCT rather than applying the update again" in html
    assert "Recovery prepares the database, then checks for unfinished work" in html
    assert "These messages require the separately installed console update" in html


def test_built_in_readme_explains_pipeline_storage_and_current_limits():
    html = how_nct_works_page().body.decode()

    assert "Operator reference" in html
    assert 'href="#scoped-hostnames"' in html
    assert "Possible address reuse" in html and "Observations and sources" in html
    assert "A late import from an earlier interval stays in history" in html
    assert "Review time is separate" in html
    assert 'href="/hostnames#scopedHostnameReview"' in html
    assert 'href="/hostnames#arkimeDnsEvidence"' in html
    assert 'href="/hostnames#hostnameReview"' in html
    assert "<strong>Review scope</strong> beside a saved answer" in html
    assert "<strong>Review a saved VyOS table</strong>" in html
    assert "Saving an export or lease table leaves the approval decision with the analyst." in html
    assert "When required evidence is retired, the affected name is suspended" in html
    assert "restart on page one" in html and "Decision history keeps the original decision" in html
    assert "returns to page one with your filters" in SHELL_SCRIPT and "Retired sources lose their links" in SHELL_SCRIPT
    assert "Missing or ambiguous observation times stay unknown" in html
    assert "Open evidence only opens the file" in SHELL_SCRIPT
    assert SHELL_SCRIPT.count("bulkApply:[") == 1
    assert "Filter by IP, then check the scope, date and reason" in SHELL_SCRIPT
    assert "cover the full DNS window" in html and "uses the later end" in html
    assert "covers the full DNS window" in SHELL_SCRIPT and "Same-segment ARP" in SHELL_SCRIPT
    assert "The ingestion pipeline" in html
    for phase in (
        "Collect or import", "Retain original evidence", "Record the observation",
        "Assign network context", "Verify and parse", "Build scoped observations",
        "Analyze and correlate", "Compare and explain change",
    ):
        assert phase in html
    for storage in ("Artifact storage", "SQLite database", "Derived-result storage", "This browser"):
        assert storage in html
    assert "does not guess from a CIDR or filename" in html
    assert "Mission Environment provides one administrator-reviewed active scope" in html
    assert "New mixed, combined, manual, and unassociated collection retains" in html
    assert "historical evidence may remain Unknown or unscoped" in html
    assert "New schedules pin the reviewed context" in html
    assert "Scheduled scan startup recovery:" in html
    assert "Run unfinished work self-check" in html
    assert "preserves the original before replacing a matching file" in html
    assert "An application update alone cannot replace the host helper" in html
    assert "Recovery can wait up to 15 minutes" in html
    assert "Retirement history mismatch" in html
    assert "Do not copy, merge or reset it" in html
    assert "check the service and unfinished work" in html
    assert "Genuinely older interrupted schedules are converted once and paused for review" in html
    assert "Uncertain network contact never resumes automatically" in html
    assert "Scheduled queue checks:" in html
    assert "Each scheduler check starts at most one batch" in html
    assert "Unexpected scheduler failures are recorded in the application log" in html
    assert "Scheduled scan context:" in html
    assert "Splitting a schedule into smaller target batches does not expand the addresses contacted" in html
    assert "Older scans with missing selection or scope are not silently relabelled or reassigned" in html
    assert "Automatic saved analysis:" in html
    assert "Unmarked historical scans retain Prepare from saved scan" in html
    assert "failed or interrupted calculations require an explicit retry" in html
    assert "Assign manual Nmap context" in html
    assert "Follow automatic scan processing" in html
    assert "New uploads then enter background processing automatically" in html
    assert "Older retained scans keep Queue retained evidence" in html
    assert "records an automatic admission decision before the background job" in html
    assert "Older unscoped or cross-context imported scans remain unavailable" in html
    assert "Several subnets may share one scope" in html
    assert "saves the analysis and its source and scope links all at once" in html
    assert "If any part fails, none of those new processing records is published" in html
    assert "will not grant scan authority" in html
    assert "require every scan to be assigned first" in html
    assert "Planned optional tasking will help a lead coordinate work" in html
    assert "not observed in this collection" in html
    assert "Optional exact-content compaction" in html
    assert "administrator-confirmed" in html
    assert "automatic pruning remains disabled" in html
    assert "saved reusable analyses as <strong>Current</strong>, <strong>Stale</strong>, or <strong>Unknown</strong>" in html
    assert "Current means only that the saved calculation rules match this build" in html
    assert "A Saved interface recheck also needs correctly formatted" in html
    assert "This retry cannot apply an update or restore a backup" in html
    assert "Review backup restore shows the backup time" in html
    assert "Review original restart resumes the original installation without a backup swap" in html
    assert "Cancel is selected first" in html
    assert "<strong>Saved calculation versions</strong> groups exact retained families" in html
    assert "version inventory counts, not counts of scans, evidence encounters, jobs" in html
    assert "These labels and views do not delete evidence or automatically rerun analysis" in html
    assert "<strong>View inputs</strong> shows the direct inputs declared by one calculation" in html
    assert "they are provenance, not extra analysis steps" in html
    assert "<strong>Show calculations using this input</strong> lists saved records" in html
    assert "older or unknown calculation contracts remain visible as unsupported candidates" in html
    assert "not a prediction that changing a file would invalidate a result" in html
    assert "does not open or rehash source files" in html
    assert "A dry run reports only" in html
    assert "Nmap scan — active network contact" in html
    assert "rebuilds its capture boundary immediately before contact" in html
    assert "omits traffic where the scanner is serving the NCT application" in html
    assert "fails before network contact instead of starting an unrestricted capture" in html
    assert "allows a short, bounded capture drain" in html
    assert "checks the closed file for complete packet records" in html
    assert "header-only, truncated, unreadable, or empty requested capture" in html
    assert "results and capture diagnostics remain retained for review" in html
    assert "new scans stay blocked until the unfinished work is safely recovered" in html
    assert "Review result in that row" in html
    assert "Closing with unsaved edits asks" in html and "A failed refresh leaves" in html
    assert "Unknown capture coverage still prevents continuity comparison" in html
    assert "Management report" in html and "Approvals stay with each address and scope" in html
    assert "Compare profiles" in html and "same management IP and collection scope" in html
    assert "Software compatibility remains unverified" in html and "IOS from NX-OS" in html
    assert "Unknown hardware is optional" in html and "does not verify commands" in html
    assert "Compare device identity" in html and "Other direct reports" in html
    assert "Approve and publish" in html
    assert "Individual collections and manual uploads take effect" in html
    assert "Close review leaves it pending" in html
    assert "Review device identity:" in html
    assert "Device capture checks:" in html
    assert "Failed accountability capture:" in html
    assert "do not substitute a header-only or damaged capture" in html
    assert "Emergency Stop &amp; Clear workflow" in html
    assert "Forced or abnormal capture shutdown" in html
    assert "initial discovery capture separately" in html
    assert "not captured" in html
    assert "NCT discards that entry after use" in html and "One-time passwords" not in html
    assert "Device boundary and shared vault" in html
    assert "An empty enabled list blocks all pulls" in html
    assert "unlock it for each matching prompt" in html
    assert "Reported neighbors are for review only" in html
    assert "Device review queue" in html
    assert "These rows cannot transfer approvals or accounts." in html
    assert "Management choices" in html and "independent of Nmap ranges" in html
    assert "Skip for now" in html and "leaves drafts and queued work unchanged" in html
    assert "Approval never initiates contact" in html
    assert "NCT never tries the next account automatically" in html
    assert "queues a new local calculation from the retained source" in html
    assert "keeping the older saved result as historical evidence" in html
    assert "preview lists every external command and where each action runs" in html
    assert "immutable device collection profile versions" in html
    assert "Device collection profiles and scope" in html
    assert "It never stores a password, key path, collection note" in html
    assert "Copy collection settings from history also creates only a draft" in html
    assert "still requires a reason and confirmation" in html
    assert "retains its historical label but selects nothing" in html
    assert "Delete profile action removes a profile from future selection" in html
    assert "preserves its immutable versions" in html
    assert "Uploading existing Nmap XML" in html
    assert "Saved Network" in html and "Network Scope" in html
    assert "preselects the exact current reviewed Mission Environment scope" in html
    assert "The initial note is optional" in html
    assert "Configuration-derived and historical one-click creation paths remain unassociated" in html
    assert "affects future collection only" in html
    assert "Hunt reads that saved assessment" in html
    assert "Reading Hunt evidence" in html and "Exposure unknown" in html
    assert "Totals and exports cover the full saved report" in html
    assert "does not claim that every historical scan or manual import already has one" in html
    assert "Historical adoption and refresh against a new dataset require separate explicit actions" in html
    assert "Repair saved scope handoff" in html
    assert "keeps the original failed admission in history" in html
    assert "does not select or change a scope, contact the network, rerun Nmap" in html
    assert "candidates for analyst validation" in html
    assert "never executes exploit code or contacts a scanned system" in html
    assert "Viewer accounts can read shared evidence" in html
    assert "Current scan and device-configuration comparisons are available" in html
    assert "Processed evidence by Network Scope" in html
    assert "Inspect and compare processed receipts" in html
    assert "neutral Record A and Record B" in html
    assert "Coverage-aware historical service classification" in html
    assert "Observed is the scan time" in html and "different MAC on each interface" in html
    assert "Retry local verification" in html
    assert "does not reconnect to the device" in html
    assert "conversion is required" in html
    assert "do not use or write that old processing route" in html
    assert "outside the other record's selected ports is Not assessed" in html
    assert "unambiguous closed result" in html
    assert "does not say the service is gone now" in html
    assert "does not create a service change" in html
    assert "Versioned coverage receipts retain successful completion" in html
    assert "Latest supported and last confirmed Nmap source windows" in html
    assert "last confirmed positive observation" in html
    assert "Per-service last confirmed open source windows" in html
    assert "later closed or narrower scans do not erase" in html
    assert "saved evidence windows rather than a live check or exact Last Seen time" in html
    assert "source-reported MAC/IP associations within one scope" in html
    assert "Current reported service state" in html
    assert "did not assess the port" in html
    assert "latest defensible saved source report" in html
    assert "does not read source files or contact the network" in html
    assert "possible address reuse or a DHCP-related hypothesis" in html
    assert "does not prove one device, DHCP movement" in html
    assert "physical-device reconciliation, DHCP-cause proof" in html
    assert "never treats processing time as observation time" in html
    assert "Bounded manual or automatic Arkime Sessions JSON intake" in html
    assert "A complete Arkime query result does not prove complete packet capture" in html
    assert "Opening the page reads saved records" in html
    assert "Pull now, Retry same window, Pull DNS details and enabled schedules contact Arkime" in html
    assert "Failed, cancelled, interrupted, capped, and incomplete pulls remain visible" in html
    assert "Arkime traffic-pattern review" in html
    assert "a destination-port choice keeps its transport and port together" in html
    assert "every source-reported group separate" in html
    assert "never aggregates those groups into top-talker rankings" in html
    assert "the complete selected source" in html
    assert "not network-wide First Seen or Last Seen" in html
    assert "Rankings from this same source" in html
    assert "does not merge or deduplicate overlapping imports" in html
    assert "It does not contact Arkime, run a live query" in html
    assert "literal reported value named “unknown” remains a separate reported value" in html
    assert "same frozen Network Scope and exact destination address" in html
    assert "Observed / Scan Mismatch" in html
    assert "Passively observed" in html
    assert "Not actively validated" in html
    assert "Passive only in this scope" in html
    assert "does not mean the address was never scanned" in html
    assert "Observed packets do not prove that a connection succeeded" in html
    assert "excludes it from this active comparison" in html
    assert "Build details · version" in html
    assert "registered Nmap and device artifacts" in html
    assert "operator hostname upload" in html
    assert "does not retain the uploaded file bytes as an Artifact Registry artifact" in html
    assert "byte-for-byte identical saved Nmap files" in html
    assert "If the contents changed or the details no longer match" in html
    assert "Reusing a saved reading never skips or starts a network scan" in html
    assert "Map and Network Devices use a separate verified topology reading" in html
    assert "Map starts with separate lines" in html
    assert "Overlay: Interface scopes" in html
    assert "Review interface scope" in html
    assert "When ranges overlap" in html
    assert "Technical topology" in html and "make and model" in html
    assert "Selected scopes" in html and "Choose one scope for downloads or VLAN Focus" in html
    assert "Choose Phone" in html and "compare MAC evidence" in html
    assert "routine ownership in Details" in html and "key omits this sample" in html
    assert "Start grouped" in html and "Back to view" in html
    assert "The overview stays out of shared diagrams" in html
    assert "Press Tab to bring an offscreen device or subnet heading into view" in html
    assert "Line jumps" in html and "Fields for sharing" in html
    assert "Hand-placed bends stay fixed" in html
    assert "Connection evidence" in html and "grouped line or its caption" in html
    assert "multiple source links" in html and "cannot confirm a physical cable" in html
    assert "additional distinct saved roles" in html and "Possible matches receive no badge" in html
    assert all(f"<strong>{code}</strong>" in html for code in ("DC", "DNS", "NTP", "+N"))
    assert "orange dashed line" in html and "switch or virtual bridge" in html
    assert "blue LLDP/CDP neighbor report" in html
    assert "Connection review" in html and "Review changes" in html and "dispute or revoke" in html
    assert "Review needed" in html and "verification source or notes" in html
    assert "Verified TCP phase" in html and "Verified UDP phase" in html
    assert "Missing or overlapping host times" in html
    assert "Open in scan only" in html and "no matching destination IP" in html
    assert "Preview Visio export" in html and "Download Visio" in html and ".vsdx" in html
    assert "Select a count to inspect each connection" in html
    assert "The count adds no device or network hop" in html
    assert "NCT withholds the summary and tells the analyst" in html
    assert "automatically receive a protected tracking record" in html
    assert "Deleting that collection cannot be undone" in html
    assert "These safeguards work automatically" in html
    assert "<strong>Prepare from saved scan</strong> builds reusable Nmap analysis" in html
    assert "A finalized failed, cancelled, timed-out or completed-without-Nmap scan may still offer" in html
    assert "no hosts reported in this retained XML" in html
    assert "does not repair accountability or make the scan successful" in html
    assert "Analyze can open only that exact retained XML result" in html
    assert "It does not offer that source to Hunt, Reach, Map, comparisons or scoped evidence processing" in html
    assert "the earlier attempt remains Interrupted and NCT creates one new protected attempt" in html
    assert "Queued work resumes automatically after an application restart" in html
    assert "does not silently continue a half-finished calculation" in html
    assert "every retained scan remains inside the dropdown for its exact recorded subnet" in html
    assert "Scan History does not offer individual or bulk scan deletion" in html
    assert "Host lists or unusable legacy target metadata" in html
    assert "System Health provides the larger request history, source scan status, requester, attempts, outcome" in html
    assert "Every file encounter keeps its own source" in html
    assert "Previously saved unregistered scan files remain readable" in html
    assert "add no operator action or button" in html
    assert "<strong>Current Network paging:</strong>" in html
    assert "merged <code>scan.xml</code> is the analysis input" in html
    assert "Register older evidence" in html
    assert "Backfill existing evidence" in html and "Prepare from saved scan" in html
    assert "Missing coverage stays unknown" in html
    assert "not mistaken for competing merged scan inputs" in html
    assert "no more than 100 matching hosts" in html
    assert "complete inventory before a page is selected" in html
    assert "tied to an exact source revision" in html
    assert "refreshes from the first page instead of mixing evidence versions" in html
    assert "LFA always evaluates the complete selected subnet" in html
    assert "filtered IP export includes every matching address" in html
    assert "Hunt, Reach, and Map continue to use the complete internal model" in html
    assert "does not contact the network, remove evidence, or change" in html
    assert "<strong>Investigation note folders:</strong>" in html
    assert "exact folder and note counts, full path, and current shared-page impact" in html
    assert "The preview remains valid only while that folder and its contents stay unchanged" in html
    assert "either completes for the whole folder or changes nothing" in html
    assert "Moving a folder carries everything inside it to the new location" in html
    assert "One move supports up to 1,000 total items" in html
    assert "a larger folder stays in place" in html
    assert "nested inside up to 128 parent folders" in html
    assert "another analyst’s folder" in html
    assert "A folder that still contains items cannot be changed into a note" in html
    assert "download Markdown first" in html
    assert "foundation/evidence-engine-v2" in html
    assert 'href="/settings/system-health"' in html
    assert 'href="/settings/network-scopes"' not in html
    assert 'href="/settings/mission-environment#missionScopePanel"' in html
    assert "Mission Environment declarations" in html
    assert "A scope marked Prohibited blocks command preview" in html


def test_readme_escapes_build_identity():
    html = how_nct_works_page(
        app_version="<script>bad()</script>", build_id='bad"id', build_commit="<bad>",
    ).body.decode()
    assert "<script>bad()</script>" not in html
    assert "&lt;script&gt;bad()&lt;/script&gt;" in html
    assert "bad&quot;id" in html
    assert "&lt;bad&gt;" in html


def test_hamburger_menu_links_to_built_in_readme_and_guide_knows_the_page():
    assert 'id="nct-readme-link" href="/help/how-nct-works">How NCT Works</a>' in SHELL_SCRIPT
    assert "location.pathname==='/help/how-nct-works'" in SHELL_SCRIPT
    assert "Start with Review a network." in SHELL_SCRIPT
    assert "Check What makes contact before starting a scan or device collection." in SHELL_SCRIPT


def test_readme_route_is_available_to_every_authenticated_role(tmp_path, monkeypatch):
    import app.main as main

    monkeypatch.setattr(main, "DB_PATH", tmp_path / "analyzer.db")
    monkeypatch.setattr(main, "auth_enabled", lambda: True)
    for role in ("viewer", "analyst", "admin"):
        monkeypatch.setattr(
            main, "session_identity",
            lambda *args, selected_role=role: {
                "username": "test", "display_name": "Test", "role": selected_role,
            },
        )
        with TestClient(main.app) as client:
            response = client.get("/help/how-nct-works")
            assert response.status_code == 200
            assert "How NCT works" in response.text
            assert "Diagnose without changing NCT" in response.text
            assert "sh scripts/nct-diagnostic-report.sh" in response.text
            assert "bounded log signal counts" in response.text
            assert "raw log text" in response.text
            assert "partial result appears only in the terminal" in response.text
            assert 'data-guide-context="safe-diagnostics"' in response.text
            assert "Recover an unavailable installation or unfinished work" in response.text
            assert "nct-recover-installed.sh --container nct" in response.text
            assert "Resume storage maintenance" in response.text
            assert "nct-reset-unfinished.sh --container nct" in response.text
            assert "Resume preserved scans" in response.text
            assert "Resume passive pulls" in response.text


def test_readme_route_redirects_an_unauthenticated_user(tmp_path, monkeypatch):
    import app.main as main

    monkeypatch.setattr(main, "DB_PATH", tmp_path / "analyzer.db")
    monkeypatch.setattr(main, "auth_enabled", lambda: True)
    monkeypatch.setattr(main, "session_identity", lambda *args: None)
    with TestClient(main.app, follow_redirects=False) as client:
        response = client.get("/help/how-nct-works")
        assert response.status_code == 303
        assert response.headers["location"] == "/login?next=/help/how-nct-works"


def test_first_reader_topics_and_accurate_boundaries():
    import re
    full = how_nct_works_page().body.decode()
    restricted = how_nct_works_page(assigned=True).body.decode()
    assert full.index('class="quick-links"') < full.index("Find a walkthrough")
    assert full.index("Review an existing network") < full.index("Manage custom roles")
    assert "Historical device records without verified analysis require conversion" in full
    assert "earlier on-demand behavior" not in full
    assert "Ask an administrator to manage uploads" in full
    assert "Firewall only keeps the existing route" in full
    assert "If Hunt, Reach or Collection History is missing" in full
    assert "Evidence Library or Arkime stays open if available" in restricted
    assert "only Pull now or an enabled schedule" not in full
    assert "Build details" not in restricted and "Manage custom roles" not in restricted
    assert set(re.findall(r'<a href="([^"]+)"', restricted)) == {"/access"}
    assert "This field defines how the current task" not in SHELL_SCRIPT
    assert "panel.querySelectorAll('.hint,.meta')" not in SHELL_SCRIPT
    assert "Array.isArray(steps)" in SHELL_SCRIPT


def test_admin_review_distinct_from_scan_permissions():
    from app.update_ui import updates_page
    setup = updates_page(admin=True).body.decode()
    assert "Scans use their existing permissions" in setup
    assert "Review protection" not in updates_page().body.decode()
    assert "Enable protection and release" in setup
    assert "scope" in setup and "older incompatible builds" in setup
    assert "Review evidence protection" in SHELL_SCRIPT and "Review receipt protection" in SHELL_SCRIPT
    assert "existing grants" in SHELL_SCRIPT.lower()
    assert "Scans need no additional approval" in how_nct_works_page().body.decode()
