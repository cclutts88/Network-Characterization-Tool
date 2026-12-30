# Workstations first-use assessment

29 December 2026 · Chicago · Started 20:24:10 · First browser trial 20:31:44–20:40:56

**Verdict** · The Guide helped a new analyst avoid granting excessive access. A limited analyst could not complete the entire assignment independently. An instructor had to take over subnet management, Arkime setup, Hunt and Reach. Granting the full administrator role would hide the problem.

## Method

A reviewer with no prior NCT context received the task, fictional addresses and the access limits. They used Chrome, NCT's own help and no procedural hints. A separate observer checked the saved decisions and application responses. The first reviewer used hover and keyboard help. The instructor found Guided Setup. The restricted user could read How NCT Works but found no dedicated batch walkthrough. The first trial used the application from 1ae2654 in an isolated Linux copy with no route to the Range. Login, permissions, account assignment, review, storage and evaluation ran in the application. HTTPS context, device trust, device responses, active scan output and Arkime transport were simulated. Only disposable identities and samples were used. No device was contacted and no firewall rule was applied.

## What the reviewer accomplished

| Task | Observed result |
| --- | --- |
| New account and reusable role | Created one Individual and one custom role. The effective grant was a direct Range assignment. The saved role had zero links and zero future defaults. The reviewer did not demonstrate linked rollout. |
| Allowance | Six views, original Arkime responses, retained batch files, reviewed batch, use of two assigned accounts, publication and self-approval. No single device, vault management, export, other scope or scan right. A missing control was not counted as proof of server denial. |
| Workstations | The analyst withheld scanning because the available grant includes **every eligible current and future network** in the scope. The instructor initially missed Saved Networks under Scan Details, recovered through New Scan, saved the network in Range and edited its description. |
| Characterization | Instructor submitted Standard Characterization. NCT reported Completed · partial. The simulator retained a separate import and supplied no aggregate scan file for this job. Its host count was unknown. The five hosts below came from a separate training baseline added after initial account setup and before the batch started. |
| Device batch | The first password confirmation opened a blank review above Cancel and Start collection. The reviewer canceled, rebuilt the selection and checked both command lists. Both results arrived together and were held. VyOS was approved as router with hardware unknown. The pfSense text sample lacked sufficient configuration evidence. It stayed pending. The restricted screen obscured the specific reason that the instructor could read. File links were visible. Downloads were not tested. |
| Arkime | The instructor used the walkthrough to save a paused profile and request one 10-minute window. The analyst could see two sessions and an original-source link. A reader was already staged. Installing the reader, certificate validation and a real API exchange were outside this test. |
| Hunt and comparison | The earlier scan showed five hosts. There were two workstation addresses in that scan. One was also seen in the passive sample, one appeared only in the scan, and another appeared only in passive data. Both observed sessions went to the HTTPS endpoint. A complete query did not establish capture coverage. |
| Reach and firewall test | Instructor saw Expected Allowed. A route-only scenario remained allowed, adding a first-position deny projected Expected Blocked and substituting a permit stayed allowed. The UI required a route for forwarded traffic. The retained path ended at a missing next hop. The result describes a model, not proven end-to-end enforcement. |

## Why the screens disagreed

Hunt and Reach could read the retained five-host scan. The restricted views showed three addresses from Arkime. The port comparison reported Observation only despite an open port in the historical scan. The training store had zero normalized endpoint and service assessments. The comparison requires those assessments. This explains the difference in this exercise. When the assigned sample files were processed in a disposable copy, comparison stayed unresolved because the host times were missing. A separate record with per-host times for the same service in the same scope produced one matching service. All three original file hashes remained unchanged. This does not establish a live ingestion failure. The Approved hostnames view also listed unnamed rows. It shared its address list with inventory.

A separate policy-only evaluation against the same saved training data projected blocked for deny and allowed for permit. Re-evaluating the original flow still returned allowed. The existing evaluator can answer the question without adding a route. The browser workflow should make that choice explicit.

## Follow-up on the development copy

A second first-time analyst used Chrome from 20:41:30 to 20:44:58 in a new isolated exercise. A preassigned Range-only account had the broader scope-wide scan right in a scope with only one eligible network. This was a separate permission decision for this exercise. The analyst canceled a scan preview, verified no submission, then started the simulation. The scan was partial again. No processed hosts appeared in the restricted inventory.

After unlocking, both destinations and all 12 pfSense and 10 VyOS command entries appeared. Cancel kept the selected accounts, purpose and session. The reviewer reopened the plan, started one batch and published both supported reports without a hint. The second pfSense sample contained a full configuration instead of just runtime text. It was a new test input, not a correction of the original. One result returned an access or safety conflict. Refresh and reopening worked. Its cause was not established. The reviewer locked the vault, signed out and closed the tab.

The new reviewer used Tab, hover, Enter and Guide pinning. They wanted device names in the preview, focus returned to the launching control after Cancel, help inside dialogs, accessible command text, and examples of interpreting a partial scan, selecting a role and finding published reports. The browser's accessibility view did not expose the expanded command text to this reviewer. Confirm with assistive technology before drawing a broader conclusion.

**Development checks** · The original confirmation lost its content under a delayed close. The corrected browser tests verified cancellation, retained inputs, malformed verification, empty preview and removed target rows without sending a start request. The Guide and both editions of How NCT Works were updated. The publication message now distinguishes missing evidence from reviewer permission. The final adjustment to message precedence was checked by regression tests after the second browser exercise began. Independent review cleared the changes for foundation development. 224 focused Linux tests and six browser widths passed. Local Proxmox validation of the corrected build remains open. No deployment or change to Range data, accounts, device trust or policies.

## Training priorities

1. **Protect the final review.** A delayed close from password verification could clear the next dialog. Retain the plan, require a verified response and refuse missing review content. Explain why an otherwise complete pull must wait.
2. **Make the handoff explicit.** Show the difference between a saved role and a linked user, separate account assignments and the broad scan grant. Give limited users an expandable batch tutorial and a list of what to request from an administrator. Do not silently grant wider access.
3. **Explain evidence differences.** Link the scope, record, time, assessment status and coverage used by each view. Distinguish no approved name from an approved record. Repeat on fully processed synthetic results with both agreeing and conflicting observations.
4. **Make a firewall-only test discoverable.** Separate a proposed policy from a proposed route and keep missing-path warnings next to the outcome. A partial path needs a clear limit on how far the verdict applies.
