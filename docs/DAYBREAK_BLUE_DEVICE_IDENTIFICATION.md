# Daybreak Blue handoff · Device identification before collection

22 December 2026 · NCT foundation · Design and engineering request from Chris

**Question to resolve** — Can an analyst select a host and see which device it is, what it does, and why NCT recommends a particular collection plan? Today the answer is partial. Live Host Inventory reads saved evidence. It never interrogates a device. Device Collections already offers suggestions, but a suggestion can come from a profile or a neighbor and may be incomplete. A successful collection against a manually selected platform does not prove automatic identification.

## Start here

Use `C:\Users\chris\OneDrive\Desktop\Net_Char_Tool\nct-foundation` on `foundation/evidence-engine-v2`. Read the parent `NCT-HANDOFF.md`, both `AGENTS.md` files, [operating rules](NCT_PROJECT_OPERATING_RULES.md), [roadmap](../ROADMAP.md), [boundary review](PROTECTION_BOUNDARY_REVIEW.md) and [operator workflow](DEVICE_VAULT.md). Check the branch, current changes and installed build before relying on this snapshot.

The application baseline is `52998b8`. VM 301 was still serving `169d20c` at handoff. The manual inventory review passed isolated development checks. Live deployment has a separate gate. See the desktop handoff and the Obsidian report **Live Host Inventory 52998b8** for the rehearsal result. Preserve the open Map draft, both existing device restrictions, evidence, accounts, settings and recovery history. No live change, new device contact, GitHub push or change to stable main is part of this handoff.

## First deliverable

Trace a known device and an unknown device from Host Inventory through New collection to the command preview. Show Chris a compact proposal, including the evidence link and conflict state, before adding a new identification step or changing the contact model. Start with retained, scoped evidence. If the evidence is insufficient, make that visible and keep the existing manual path available within its current safeguards. Any future device interrogation needs a separate decision on authorization, supported platforms and failure handling. No background discovery, credential trials, guessing command families or automatic retries.

## What to reuse

| Existing component | What to examine |
| --- | --- |
| [Inventory review](../app/inventory_review.py) and [its UI](../app/inventory_review_ui.py) | A 30-second refresh reads retained evidence. Scannable is a scoped planning decision. It grants no contact. Preserve holds and previous verified records. |
| [Device review](../app/device_review.py) | `identify` separates direct output from neighbor claims. `build` reconciles reports, declared labels, profiles and conflicting identities. Preserve reporter, observed device, source link, scope and time separately. |
| [New collection](../app/device_review_ui.py) | A single supported hint can prefill the plan. The operator can select a profile that replaces suggestions. Check for stale values in both paths. |
| [Plan and preview](../app/device_configs.py) and [profiles](../app/device_collection_profiles.py) | Reuse the supported platform and role combinations, plan checks and preview. Test agreement between the template catalog and saved profiles. Avoid another command catalog. |

## What a safe result looks like

- Show **manufacturer/model**, **software platform**, and **role or roles** separately. A virtual pfSense firewall may have a virtual adapter vendor. A manufacturer alone may support several incompatible operating systems. Unknown fields stay unknown.
- Distinguish direct evidence, a neighbor's report, a saved profile and a human decision. Link each suggestion to the relevant retained source. Never attribute the neighbor's make to its reporter. A MAC prefix, name, address, port or generic service by itself is insufficient.
- Recommend only a compatible, supported plan. Existing templates cover VyOS, pfSense, Cisco, Juniper and UniFi. Router plus firewall is supported where both roles exist. Switch combined with another role is currently rejected. An ambiguous combination needs review. Do not silently drop a role or select the first match.
- Keep the default view short. For example, **pfSense · Router + Firewall · Manufacturer unknown · Review evidence**. Show the reasoning and original sources on demand. Require analyst confirmation and the existing command preview. Retain the explicit contact action, active scope, device boundary, Global No-Strike, account checks and evidence capture.
- Recheck eligibility when reports, profiles, scope, exclusions or identity change. Invalidate stale suggestions and previews. Respect retirement and access restrictions on all evidence links and prior decisions. Show when a source is no longer available without restoring it or revealing restricted details. Automatic one-hour acceptance remains deferred until immutable result identity and trusted review-ready time exist.

## Acceptance examples

| Input | Expected observation |
| --- | --- |
| Retained VyOS and pfSense reports | Correct platform suggestion with a working link to each report. Roles supported by evidence or left for the analyst. No inferred physical make. |
| Supported switch and a router reporting it | Each device keeps its own platform and roles. Inspect the preview for the selected device only. |
| Unsupported platform, generic Linux response or MAC-only clue | No invented make or executable recommendation. Explain what is missing. |
| Conflicting profile, changed chassis, retired source or stale simultaneous edits | No silent overwrite or stale plan. Require review and retain history. |
| Same IP in two scopes, excluded host, boundary off or viewer account | No cross-scope suggestion, authorization change or contact. Preserve the existing restrictions. |

Use synthetic or sanitized retained fixtures first. Exercise [device review](../tests/test_device_boundary_vault.py), [profile validation](../tests/test_device_collection_profiles.py), [inventory](../tests/test_inventory_review.py) and [browser flow](../tests/novice_review_browser.cjs). Include the built-in [How NCT Works guide](../app/how_nct_works_ui.py), its [tests](../tests/test_how_nct_works_routes.py) and tutorial with any implementation. Verify evidence links, refresh, restart and the command preview with a signed-in browser. Use separate novice, backend and independent reviewers, then run stability checks for duplicated logic and repeated processing. Qualify changed code in isolated Linux and on a disposable local Proxmox copy. Report unresolved gaps and separate development, Range and mission status. A changed application needs its own package, rehearsal and clearance.
