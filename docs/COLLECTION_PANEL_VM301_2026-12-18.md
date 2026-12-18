# New Collection panel on Range VM 301

On 18 December 2026, Recovery operation `211dcdba` installed
`0.16.0-local-r9-panel-12dde4f` from `b56ab29`. The installed commit is
`12dde4ffa27f1e3159b0dd8e85b78cc40fbbdc66`. Package SHA-256 is
`226bf4415d52bebe9bb43bd98046f798164b5c4d9f3f37477d60c482e6a9b9ff`.

## Operator checks

In Chrome, **Device Collections → New Collection** opened on the queue.
With the VyOS row expanded, **Enter device manually** opened the panel
beside the list. **Back to queue** kept that row expanded. Both the
VyOS and pfSense rows remained blocked for planning approval because
the device boundary is off. The vault remained locked. Chrome showed
no saved devices in the optional Nmap picker, as before this update.
The isolated test browser had blocked that optional request.

The installed pages also passed checks through a restricted browser
relay. At 1920 pixels wide the queue and panel had a 16-pixel gap with
no clipping or horizontal overflow. Search, draft retention, preview
navigation, Escape and focus restoration passed. Both guided tutorials
completed. The browser reported zero page errors or unexpected writes.

Approval, account and vault changes, delayed starts and cancellation
used simulated responses. A second start stayed blocked. Cancelling at
the password prompt kept the panel locked until the matching run showed
a terminal status. No live device contact was attempted. No credential,
approval, profile or boundary was changed.

## Release checks

All 176 application files matched the commit. The packaged application
passed 53 focused tests. A disposable update and backup restore passed
before installation. The host helper and Recovery console were unchanged.

Recovery verified the backup, evidence and administrator sign-in. All
ten completion times were ordered. NCT was healthy and idle after restart.
Seven checks matched the scope and assignment history. Retained counts,
ownership, layouts, the saved physical connection and passive comparisons
matched the baseline. Both map layouts and downloaded offline files passed.
