from __future__ import annotations

from fastapi.responses import HTMLResponse


def hostname_page() -> HTMLResponse:
    return HTMLResponse(
        r'''<!doctype html>
<html class="nct-shell-loading" lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <style id="nct-shell-bootstrap">html.nct-shell-loading body{visibility:hidden}</style>
  <title>NCT · Hostnames</title>
  <style>
    :root{color-scheme:dark;--bg:#091016;--panel:#111c25;--line:#263f49;--text:#edf6fb;--muted:#9eb0b8;--accent:#53d1b6;--blue:#64a9ff;--good:#61d095;--warn:#ffc66d;--bad:#ff837a}*{box-sizing:border-box}body{margin:0;background:radial-gradient(circle at top right,#102c35,#091016 44%);color:var(--text);font:14px/1.45 system-ui,-apple-system,Segoe UI,sans-serif}header,main{max-width:1480px;margin:auto}header{position:sticky;top:0;z-index:100;padding:16px 0 14px;border-bottom:1px solid var(--line);background:rgba(9,16,22,.96);backdrop-filter:blur(14px);box-shadow:0 9px 24px #0006}.sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}.nct-brand{display:flex;width:max-content;flex-direction:column;align-items:center;margin:0 auto;color:var(--text);line-height:1;text-align:center}.nct-brand>strong{padding-left:.24em;font-size:40px;letter-spacing:.24em}.nct-brand span{margin-top:3px;padding-top:3px;border-top:1px solid var(--accent);color:var(--muted);font-size:9px;font-weight:650;letter-spacing:.09em;text-transform:uppercase;white-space:nowrap}.nct-brand span b{color:var(--accent);font-size:1.16em;font-weight:950}.nav{display:flex;justify-content:center;flex-wrap:wrap;gap:8px;margin-top:8px}.nav a{border:1px solid #315264;background:#142d38;color:#b9cadc;border-radius:7px;padding:6px 13px;text-decoration:none;font-weight:700}.nav a.active{background:var(--accent);border-color:var(--accent);color:#07171b}main{padding:24px 0 60px}.panel{margin-bottom:18px;padding:20px;border:1px solid var(--line);border-radius:13px;background:rgba(17,28,37,.95);box-shadow:0 12px 38px #0004}h2{margin:0 0 8px;font-size:20px}h3{margin:0 0 6px}.meta,.hint{color:var(--muted)}.notice{padding:12px 14px;border:1px solid #3d6e61;border-radius:9px;background:#102a27;color:#b9f0e2}.cards{display:grid;grid-template-columns:repeat(4,minmax(140px,1fr));gap:9px;margin-top:14px}.card{padding:12px;border:1px solid var(--line);border-radius:9px;background:#0b171f}.card b{display:block;color:var(--blue);font-size:22px}.methods{display:grid;grid-template-columns:repeat(3,minmax(220px,1fr));gap:10px;margin-top:14px}.method{padding:13px;border:1px solid var(--line);border-radius:9px;background:#0b171f}.method strong{display:flex;align-items:center;justify-content:space-between;gap:8px}.method p{margin:7px 0 0;color:var(--muted)}.mode{padding:2px 7px;border:1px solid #406b60;border-radius:99px;color:#b9f0e2;font-size:10px;text-transform:uppercase}.controls{display:grid;grid-template-columns:minmax(240px,1.4fr) minmax(190px,.7fr) auto;gap:10px;align-items:end}.import-grid{display:grid;grid-template-columns:minmax(260px,1fr) auto auto auto;gap:10px;align-items:end}.actions{display:flex;flex-wrap:wrap;gap:9px;align-items:center}label{display:block;margin:5px 0;color:#bed0da;font-size:12px;font-weight:700}input,select{width:100%;padding:10px 11px;border:1px solid #344754;border-radius:8px;background:#0b141b;color:var(--text);font:inherit}button{padding:9px 12px;border:1px solid #3b6f91;border-radius:7px;background:#174665;color:#fff;font:inherit;font-weight:750;cursor:pointer}button.secondary{background:transparent;border-color:#49617d}button:disabled{opacity:.5;cursor:not-allowed}.status{min-height:22px;margin-top:10px;color:var(--muted)}.status.good{color:var(--good)}.status.bad{color:var(--bad)}.status.warn{color:var(--warn)}.table-wrap{max-height:none;overflow-x:auto;overflow-y:visible;border:1px solid var(--line);border-radius:9px}table{width:100%;min-width:1024px;border-collapse:collapse}table :is(td,th){overflow-wrap:anywhere}th,td{padding:8px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}th{position:sticky;top:0;z-index:3;background:#0b171f;color:var(--muted);font-size:10px;text-transform:uppercase;letter-spacing:.05em}td{font-size:12px}.ip{font-weight:800;color:#dcecf5}.candidate{display:block;width:100%;margin:0 0 5px;padding:6px 7px;border-color:#315264;background:#0d2029;text-align:left;font-size:11px;font-weight:650}.candidate.selected{border-color:var(--accent);background:#17483f;color:#e8fff9}.candidate-entry{margin-bottom:10px;overflow-wrap:anywhere}.candidate-entry small{display:block;margin-top:2px;color:var(--muted);font-weight:500}.empty{color:#657984}.operator-entry{display:grid;grid-template-columns:1fr auto;gap:5px}.selected-name{color:#b9f0e2;font-weight:800}.selected-name small{display:block;color:var(--muted);font-weight:500}.source-chip{display:inline-block;margin-top:5px;padding:2px 6px;border:1px solid #406b60;border-radius:99px;color:#b9f0e2;font-size:10px}.evidence-link{display:inline-block;margin:2px 7px 0 0;color:#9cd4ff;font-size:10px}.lease{color:#ffe3a8!important}.hidden{display:none!important}.collector-grid{display:grid;grid-template-columns:repeat(2,minmax(300px,1fr));gap:10px;margin:14px 0}.collector{border:1px solid var(--line);border-radius:9px;background:#0b171f;overflow:hidden}.collector summary{padding:13px;cursor:pointer;color:var(--text);font-weight:800}.collector-body{padding:0 13px 13px}.collector-body p{color:var(--muted)}.script-head{display:flex;justify-content:space-between;gap:8px;align-items:center;margin:8px 0}.script-head strong{color:#b9f0e2}pre{max-height:340px;overflow:auto;margin:0;padding:12px;border:1px solid #29424e;border-radius:8px;background:#071016;color:#d7edf5;font:11px/1.45 ui-monospace,SFMono-Regular,Consolas,monospace;white-space:pre-wrap;word-break:break-word}.collection-upload{display:grid;grid-template-columns:minmax(260px,1fr) minmax(260px,1fr) auto;gap:10px;align-items:end;margin-top:14px}.collection-note{padding:10px 12px;border-left:3px solid var(--blue);background:#0c1b25;color:var(--muted)}@media(max-width:1500px){header,main{padding-left:3vw;padding-right:3vw}}@media(max-width:1100px){.methods,.collector-grid{grid-template-columns:1fr 1fr}.controls,.import-grid,.collection-upload{grid-template-columns:1fr 1fr}.cards{grid-template-columns:1fr 1fr}}@media(max-width:620px){.methods,.collector-grid,.controls,.import-grid,.collection-upload{grid-template-columns:1fr}}
    #hostnameInventoryLegacy :is(.selected-name,.ip,.lease),#hostnameInventoryLegacy .status{color:var(--text)!important}
    #hostnameInventoryLegacy .status:is(.good,.bad):not(:empty){border-inline-start:3px solid var(--good);padding-inline-start:8px;margin-block:8px}
    #hostnameInventoryLegacy .status.bad:not(:empty){border-color:var(--bad)}
    #hostnameInventoryLegacy .table-wrap{scroll-padding-inline-start:9rem}
    #hostnameInventoryLegacy :is(button,input,a){scroll-margin-block-start:calc(var(--nct-header-height,64px) + 8px)}
    #hostnameInventoryLegacy :is(th,td):first-child{position:sticky!important;left:0!important;background:var(--panel)!important;box-shadow:1px 0 var(--line);width:8rem;min-width:8rem;z-index:2}
    #hostnameInventoryLegacy th:first-child{z-index:6!important}
    #hostnameInventoryLegacy .candidate-entry .evidence-link{color:var(--accent)}
    #hostnameInventoryDetail{border:1px solid var(--line);border-radius:10px;background:var(--panel);color:var(--text);max-width:min(940px,calc(100% - 32px));width:100%;max-height:calc(100dvh - 32px);padding:18px}
    #hostnameInventoryDetail::backdrop{background:#0009}
    #hostnameInventoryDetail ul{padding-left:22px;overflow-wrap:anywhere}
    #hostnameInventoryDetail li{margin-bottom:9px}
    #hostnameApprovalSource,#hostnameInventoryEndpoint,#hostnameInventoryPrior,#hostnameInventoryDetailStatus{overflow-wrap:anywhere}
    #hostnameInventoryDetail summary{cursor:pointer;overflow-wrap:anywhere}
    #hostnameInventorySources{list-style:none;border-left:2px solid var(--line);margin-left:6px}
    #hostnameInventorySources>li{position:relative;display:grid;grid-template-columns:2fr 1.4fr 1.3fr 1fr;align-items:center;gap:12px;padding:10px 0;border-bottom:1px solid var(--line)}
    #hostnameInventorySources>li>*{min-width:0;overflow-wrap:anywhere}
    #hostnameInventorySources time{font-size:.86rem;font-variant-numeric:tabular-nums}
    #hostnameInventoryDetailStatus:not(:empty){font-weight:700;border-left:3px solid var(--accent);padding-left:10px;margin:8px 0 14px}
    @media(max-width:850px){#hostnameInventorySources>li{grid-template-columns:1.5fr 1fr}}
    @media(max-width:560px){#hostnameInventorySources>li{grid-template-columns:1fr}}
    #hostnameInventorySources>li::before{content:"";position:absolute;left:-28px;top:13px;width:10px;height:10px;background:var(--accent);border-radius:50%}
    #hostnameInventorySources li small{display:block;color:var(--muted);margin-top:4px}
    #hostnameInventoryManual .replace-hostname-label{display:flex;gap:8px;align-items:start}
    #hostnameInventoryManual .replace-hostname-label[hidden],#scopedHostnameDecision[hidden],#scopedHostnameDecision [hidden]{display:none}
    #hostnameInventoryManual .replace-hostname-label input{width:auto;margin-top:3px}
    #scopedHistoryRows h3{overflow-wrap:anywhere;text-transform:none!important}
    #hostnameInventoryTable small{display:block;color:var(--muted)}
    #hostnameInventoryTable{min-width:0}
    #hostnameInventoryTable th:first-child{width:7rem}
    #hostnameInventoryTable .hostname-ipv4{white-space:nowrap}
    #hostnameInventoryTable td{overflow-wrap:anywhere}
    #hostnameInventoryLegacy{margin-top:18px}
    #hostnameVyosImport [hidden]{display:none!important}
  </style>
  <script src="/assets/nct-session.js"></script>
</head>
<body>
  <header><div class="nct-brand" aria-label="NCT, Network Characterization Tool"><strong>NCT</strong><span><b>N</b>etwork <b>C</b>haracterization <b>T</b>ool</span></div></header>
  <main>
    <section id="hostnameOverview" class="panel">
      <h2>Hostname evidence workspace</h2>
      <p class="hint" data-guide-heading="Name selection" data-guide-note="Review every retained name for an IP, then select the name NCT should use. Selecting a candidate preserves its source instead of hiding conflicting evidence.">Review the sources before choosing a name. Conflicting evidence stays available.</p>
      <div class="notice" data-guide-heading="Refresh behavior" data-guide-note="No network contact: Refreshing this page only reads completed Nmap scans, saved router/firewall/switch pulls, and operator imports already retained by NCT.">Refreshing reads saved evidence only.</div>
      <div id="summaryCards" class="cards"></div><p class="hint" data-guide-heading="Which addresses count" data-guide-note="These totals cover the retained name workspace. Review Hostnames also lists addresses with no name in the selected Network Scope. Different sources can report the same address.">These totals cover the name workspace. <a href="/hostnames#hostnameReview">Review Hostnames</a> includes unnamed IPs in your scope.</p>
      <div id="methods" class="methods"></div>
    </section>
    <section id="serverEvidence" class="panel">
      <h2>Collect from DHCP and DNS servers</h2>
      <p class="hint" data-guide-heading="Collecting server evidence" data-guide-note="Run the matching read-only collection on an authorized server, then upload its output here. NCT retains the result and does not contact the server when this page is refreshed.">Upload an export from an authorized server. Refreshing does not contact it.</p>
      <ol class="collection-steps"><li>Sign in to an authorized DHCP or DNS server with read access to the records you intend to collect.</li><li>Open the matching collector below, review its server target, then run it from the stated shell.</li><li data-guide-heading="Empty exports" data-guide-note="Confirm which collectors completed and inspect the reported row count. An unexpected zero is a warning to check access and source coverage, not proof that no hostname evidence exists.">Check which collectors finished and the row count. Zero rows may mean missing access or coverage.</li><li>Inspect the output file, transfer it through the approved path, then upload it here and review the retained DHCP and DNS counts.</li></ol>
      <div class="collector-grid">
        <details class="collector">
          <summary data-guide-key="windowsModern">Windows Server 2012 and newer</summary>
          <div class="collector-body">
            <p>Run in PowerShell on an authorized server or management host with the DHCP and DNS modules and read permission on <code>$Server</code>. The collector enumerates every IPv4 DHCP scope and every forward DNS zone it can read. Change <code>$Server</code> only for a different authorized Windows server.</p>
            <div class="script-head"><strong>PowerShell</strong><button type="button" class="secondary" data-copy-target="windowsModern" data-guide-key="windowsModern">Copy</button></div>
            <pre id="windowsModern">$Server = $env:COMPUTERNAME
$Out = Join-Path (Get-Location) "nct-hostname-evidence-windows.csv"
$Observed = (Get-Date).ToUniversalTime().ToString("o")
$Rows = @()
$Completed = @()
$Failures = @()

try {
  Import-Module DhcpServer -ErrorAction Stop
  if (-not (Get-Command Get-DhcpServerv4Scope -ErrorAction SilentlyContinue)) { throw "Get-DhcpServerv4Scope is unavailable" }
  Get-DhcpServerv4Scope -ComputerName $Server -ErrorAction Stop | ForEach-Object {
    Get-DhcpServerv4Lease -ComputerName $Server -ScopeId $_.ScopeId -ErrorAction Stop | Where-Object { $_.HostName } | ForEach-Object {
      $Rows += New-Object PSObject -Property ([ordered]@{
        source="dhcp"; ip=$_.IPAddress.IPAddressToString; hostname=$_.HostName.TrimEnd(".")
        lease_expires_at=if ($_.LeaseExpiryTime) {$_.LeaseExpiryTime.ToUniversalTime().ToString("o")} else {""}
        observed_at=$Observed
      })
    }
  }
  $Completed += "DHCP"
} catch {
  $Failures += "DHCP: $($_.Exception.Message)"
}

try {
  Import-Module DnsServer -ErrorAction Stop
  if (-not (Get-Command Get-DnsServerZone -ErrorAction SilentlyContinue)) { throw "Get-DnsServerZone is unavailable" }
  Get-DnsServerZone -ComputerName $Server -ErrorAction Stop | Where-Object { -not $_.IsReverseLookupZone -and $_.ZoneType -ne "Cache" } | ForEach-Object {
    $Zone = $_.ZoneName
    Get-DnsServerResourceRecord -ComputerName $Server -ZoneName $Zone -RRType A -ErrorAction Stop | ForEach-Object {
      $Name = if ($_.HostName -eq "@") {$Zone} else {"$($_.HostName).$Zone"}
      $Rows += New-Object PSObject -Property ([ordered]@{
        source="dns"; ip=$_.RecordData.IPv4Address.IPAddressToString; hostname=$Name.TrimEnd(".")
        lease_expires_at=""; observed_at=$Observed
      })
    }
  }
  $Completed += "DNS"
} catch {
  $Failures += "DNS: $($_.Exception.Message)"
}

if ($Completed.Count -eq 0) { throw "No hostname collector completed. $($Failures -join '; ')" }
$Rows | Export-Csv -Path $Out -NoTypeInformation -Encoding UTF8
Write-Host "Collectors completed: $($Completed -join ', ')"
if ($Failures.Count) { Write-Warning "Partial collection: $($Failures -join '; ')" }
if ($Rows.Count -eq 0) { Write-Warning "The completed collectors returned zero named records. Verify permissions and expected source coverage before treating this as evidence." }
Write-Host "Created $Out with $($Rows.Count) rows. Inspect it before transfer and upload."</pre>
          </div>
        </details>
        <details class="collector">
          <summary>Legacy Windows Server fallback</summary>
          <div class="collector-body">
            <p>For older systems without the DHCP/DNS PowerShell modules. Enter the approved scope IDs and forward lookup zones before running.</p>
            <div class="script-head"><strong>PowerShell with netsh and dnscmd</strong><button type="button" class="secondary" data-copy-target="windowsLegacy">Copy</button></div>
            <pre id="windowsLegacy">$Server = $env:COMPUTERNAME
$Scopes = @("10.0.0.0")       # Replace with DHCP scope IDs
$Zones = @("example.local")   # Replace with forward lookup zones
$Out = Join-Path (Get-Location) "nct-hostname-evidence-windows-legacy.txt"
$Failures = @()

"# NCT legacy Windows DHCP and DNS evidence" | Out-File $Out -Encoding utf8
foreach ($Scope in $Scopes) {
  "===== DHCP scope $Scope =====" | Out-File $Out -Append -Encoding utf8
  netsh dhcp server "\\$Server" scope $Scope show clients 1 | Out-File $Out -Append -Encoding utf8
  if ($LASTEXITCODE -ne 0) { $Failures += "DHCP scope $Scope returned exit code $LASTEXITCODE" }
}
foreach ($Zone in $Zones) {
  "===== DNS zone $Zone =====" | Out-File $Out -Append -Encoding utf8
  dnscmd $Server /enumrecords $Zone @ /type A /additional | Out-File $Out -Append -Encoding utf8
  if ($LASTEXITCODE -ne 0) { $Failures += "DNS zone $Zone returned exit code $LASTEXITCODE" }
}
if ($Failures.Count) { throw "Legacy hostname collection failed. $($Failures -join '; ')" }
Write-Host "Created $Out. Inspect the recorded scopes and zones before transfer and upload."</pre>
          </div>
        </details>
        <details class="collector">
          <summary>Linux DHCP and DNS servers</summary>
          <div class="collector-body">
            <p>Covers ISC DHCP, dnsmasq, and common BIND layouts used by both current and legacy systems. A Kea <code>kea-leases4.csv</code> file can also be uploaded directly.</p>
            <div class="script-head"><strong>Shell</strong><button type="button" class="secondary" data-copy-target="linuxCollection">Copy</button></div>
            <pre id="linuxCollection">OUT="$PWD/nct-hostname-evidence-linux.txt"
sudo sh -c '
for file in /var/lib/dhcp/dhcpd.leases /var/lib/dhcpd/dhcpd.leases /var/lib/misc/dnsmasq.leases /var/lib/libvirt/dnsmasq/*.leases; do
  [ -r "$file" ] || continue
  echo "===== DHCP leases $file ====="
  cat "$file"
done
for file in /etc/bind/db.* /var/named/*.zone /var/named/data/*.zone; do
  [ -r "$file" ] || continue
  zone=$(basename "$file")
  zone=${zone#db.}
  zone=${zone%.zone}
  echo "===== DNS zone $zone ====="
  cat "$file"
done
' &gt; "$OUT"
echo "Created $OUT"</pre>
          </div>
        </details>
        <details class="collector">
          <summary>Accountability PCAP</summary>
          <div class="collector-body">
            <p>Run this on an authorized Linux collection host or sensor that can see the traffic, then press <code>Ctrl+C</code> afterward. Replace <code>SERVER_IP</code> for a smaller remote-collection capture. A local-file export can legitimately produce an empty capture.</p>
            <div class="script-head"><strong>Simple tcpdump capture</strong><button type="button" class="secondary" data-copy-target="tcpdumpCommand">Copy</button></div>
            <pre id="tcpdumpCommand">sudo tcpdump -i any -nn -s 0 -w nct-hostname-collection-accountability.pcap

# Optional remote-server filter:
sudo tcpdump -i any -nn -s 0 -w nct-hostname-collection-accountability.pcap 'host SERVER_IP'</pre>
          </div>
        </details>
      </div>
      <div class="collection-note" data-guide-heading="Supported formats" data-guide-note="Legacy support: the importer recognizes NCT CSV, raw ISC DHCP lease blocks, dnsmasq leases, Kea lease CSV, BIND A records, and the netsh/dnscmd output generated above.">Legacy DHCP and DNS exports are supported. See the Guide for formats.</div>
      <p class="hint">Collection outputs may be up to 50 MB. The optional PCAP may be up to 100 MB and stays attached to the retained evidence.</p>
      <form id="evidenceImportForm" class="collection-upload">
        <div><label for="evidenceFile">DHCP/DNS collection output</label><input id="evidenceFile" type="file" accept=".csv,.txt,.log,text/csv,text/plain" required></div>
        <div><label for="accountabilityFile">Accountability capture (optional)</label><input id="accountabilityFile" type="file" accept=".pcap,.pcapng,application/vnd.tcpdump.pcap"></div>
        <button type="submit">Upload server evidence</button>
      </form>
      <div id="evidenceImportStatus" class="status" role="status"></div>
    </section>
    <section id="arkimeDnsEvidence" class="panel">
      <h2>Import and review saved session details</h2>
      <p class="hint" data-guide-heading="Saved DNS evidence" data-guide-note="Choose the Network Scope these addresses belong to. Manage Network Scopes if the right scope is missing. Import one saved Arkime session detail JSON from /api/session/{id}. NCT shows IPv4 DNS answers with their recorded name, sensor and source file. These observations do not set approved names.">Choose the original scope and upload one session detail JSON. Names still need approval. <a href="/settings/network-scopes">Manage Network Scopes</a></p>
      <form id="arkimeDnsForm" class="collection-upload">
        <div><label for="arkimeDnsScope">Network Scope</label><select id="arkimeDnsScope" name="scope_id" required><option value="">Loading scopes…</option></select></div>
        <div><label for="arkimeDnsFile">Session detail JSON (up to 1 MB)</label><input id="arkimeDnsFile" name="file" type="file" accept=".json,application/json" required></div>
        <button id="arkimeDnsSave" type="submit" disabled>Import DNS answers</button>
      </form>
      <p id="arkimeDnsImportStatus" class="status" role="status"></p>
      <p id="arkimeDnsReviewStatus" class="status" role="status">Choose a Network Scope to review saved answers.</p>
      <div class="table-wrap" data-nct-table-mode="contained" role="region" tabindex="0" aria-label="Arkime DNS answers">
        <table style="min-width:0;table-layout:fixed;overflow-wrap:anywhere"><thead><tr><th>IP address</th><th>Answer name</th><th>Observation</th><th>Saved source</th></tr></thead><tbody id="arkimeDnsRows"></tbody></table>
      </div>
      <div class="actions"><button id="arkimeDnsPrevious" type="button" class="secondary" disabled>Previous</button><button id="arkimeDnsNext" type="button" class="secondary" disabled>Next</button><button id="arkimeDnsAll" type="button" class="secondary" hidden>Show all saved answers</button></div>
    </section>
    <section id="operatorImport" class="panel">
      <h2>Hostname Upload</h2>
      <p class="hint">Upload UTF-8 CSV with <code>ip,hostname</code> columns or TXT with one <code>IP hostname</code> pair per line. This is the same retained import previously shown on Analyze.</p>
      <form id="importForm" class="import-grid">
        <div><label for="identityFile">Completed hostname list</label><input id="identityFile" type="file" accept=".csv,.txt,text/csv,text/plain" required></div>
        <button type="submit">Import names</button>
        <button id="csvTemplate" type="button" class="secondary">CSV template</button>
        <button id="txtTemplate" type="button" class="secondary">TXT template</button>
      </form>
      <div id="importStatus" class="status" role="status"></div>
    </section>
    <section id="scopedHostnameReview" class="panel">
      <h2>Scoped hostname review</h2>
      <p class="hint">Open a saved <a href="/hostnames#arkimeDnsEvidence">Arkime DNS answer</a> to review a name. For the address list, open <a href="/hostnames#hostnameReview">Review Hostnames</a>. A suffix suggests a scope. Approval requires retained evidence from that scope.</p>
      <details id="hostnameScopeRules" class="collector" hidden>
        <summary>Scope rules</summary>
        <div class="collector-body">
          <form id="hostnameScopeRuleForm" class="actions">
            <label>Hostname suffix <input id="hostnameRuleSuffix" placeholder=".test" maxlength="254" required></label>
            <label>Suggested Network Scope <select id="hostnameRuleScope"><option value="">Remove suggestion</option></select></label>
            <button type="submit">Save rule</button>
          </form>
          <ul id="hostnameScopeRuleList"></ul>
          <div id="hostnameRuleStatus" class="status" role="status"></div>
        </div>
      </details>
      <details id="hostnameNetworkImport" class="collector" hidden>
        <summary>Review a DHCP or ARP export</summary>
        <div class="collector-body">
          <p class="hint">Choose the Saved Network that the DHCP authority or local ARP observer actually served. Check the segment and timezone-aware start and end against the original export before binding it to a scope. Use the same verified segment label in both exports only when they describe the same local network.</p>
          <form id="hostnameNetworkImportForm">
            <label for="hostnameNetworkSaved">Reviewed Saved Network</label>
            <select id="hostnameNetworkSaved" name="saved_network_id" required></select>
            <p id="hostnameNetworkMissing" class="hint" hidden>Create a <a href="/scans#savedNetworkPanel">Saved Network</a> and select its Network Scope. Return here and reload this page.</p>
            <label for="hostnameNetworkFile">Original DHCP or ARP CSV</label>
            <input id="hostnameNetworkFile" type="file" name="file" accept=".csv,text/csv" required>
            <label><input name="reviewed" type="checkbox" value="true" required> I verified the authority, segment, and evidence times</label>
            <div class="actions">
              <button type="submit" id="hostnameNetworkSave">Save reviewed export</button>
              <button type="button" id="hostnameNetworkTemplate" class="secondary">CSV template</button>
            </div>
          </form>
          <details class="collector">
            <summary>CSV format and examples</summary>
            <div class="collector-body">
              <p class="hint">Choose an original CSV that matches the template. To retain older leases or hostname files as observations, use <a href="/hostnames#serverEvidence">DHCP and DNS evidence</a>.</p>
              <p class="hint">Use one authority and segment per export. A DHCP row uses a full hostname and state <code>active</code>. An ARP row can leave the name blank and uses state <code>local</code> for a verified local observation. Use <code>source-utc</code> for UTC or <code>source-offset</code> for an explicit timezone offset.</p>
              <p class="hint">Example DHCP row <code style="overflow-wrap:anywhere">dhcp,lab-dhcp,lab-vlan17,192.0.2.42,build.dev.test,02:12:22:33:44:55,2030-01-01T00:05:00Z,2030-01-01T01:00:00Z,source-utc,active</code></p>
              <p class="hint">Example ARP row <code style="overflow-wrap:anywhere">arp,lab-switch,lab-vlan17,192.0.2.42,,02:12:22:33:44:55,2030-01-01T00:08:00Z,2030-01-01T00:12:00Z,source-utc,local</code></p>
              <p class="hint">Use only times and fields supported by your source. Expiry alone, proxy ARP, and uncertain times stay in Needs review.</p>
            </div>
          </details>
          <div id="hostnameNetworkStatus" class="status" role="status"></div>
        </div>
      </details>
      <details id="hostnameVyosImport" class="collector" hidden>
        <summary>Review a saved VyOS table</summary>
        <div class="collector-body">
          <p class="hint" id="hostnameVyosGuide">Retain an IPv4 lease table or add an optional ARP snapshot for MAC comparisons.</p>
          <form id="hostnameVyosForm">
            <fieldset id="hostnameVyosSource">
              <legend>Original and source time</legend>
              <label>Table type <select name="source_format" id="hostnameVyosFormat"><option value="vyos-ipv4-leases-v1">IPv4 leases</option><option value="vyos-ipv4-arp-v1">IPv4 neighbors (ARP)</option></select></label>
              <label>Saved table <input type="file" name="file" accept=".txt,.log,text/plain" required></label>
              <label>Source router or DHCP server <input name="authority" maxlength="200" required></label>
              <label id="hostnameVyosOffset">Source UTC offset <input name="utc_offset" maxlength="6" placeholder="+00:00 for UTC" required></label>
              <label><span id="hostnameVyosCaptureLabel">Capture time with offset</span> <input name="captured_at" maxlength="40" placeholder="2026-11-24T23:45:00+00:00" required></label>
              <button type="submit" id="hostnameVyosPreview">Preview lease table</button>
            </fieldset>
          </form>
          <div id="hostnameVyosReview" hidden>
            <p id="hostnameVyosSummary" class="hint"></p>
            <p id="hostnameVyosMissing" class="hint" hidden>Add a <a href="/scans#savedNetworkPanel">Saved Network with a reviewed scope</a> when you are ready to assign rows. You can retain the original now.</p>
            <p><a id="hostnameVyosOriginal" hidden>Download the retained original</a></p>
            <div id="hostnameVyosPools"></div>
            <details class="collector">
              <summary>Review rows and source lines</summary>
              <div id="hostnameVyosRows" class="collector-body"></div>
              <p class="hint" id="hostnameVyosDnsHint">For a saved short name, use Review DNS match to compare the lease with a saved Arkime DNS answer and verify its scope.</p>
              <div class="actions">
                <button id="hostnameVyosPrevious" type="button" class="secondary">Previous rows</button>
                <button id="hostnameVyosNext" type="button" class="secondary">Next rows</button>
              </div>
            </details>
            <details id="hostnameVyosHistory" class="collector" hidden>
              <summary>Recent scope reviews</summary>
              <ul id="hostnameVyosHistoryRows" class="collector-body"></ul>
            </details>
            <label id="hostnameVyosReasonLabel" hidden>Reason for the scope correction <input id="hostnameVyosReason" maxlength="500"></label>
            <label id="hostnameVyosVerifyLabel"><input id="hostnameVyosVerified" type="checkbox"> I verified the authority, source time, and each selected scope and segment</label>
            <div class="actions"><button id="hostnameVyosSave" type="button" disabled>Save reviewed lease table</button>
              <button id="hostnameVyosAnother" type="button" class="secondary" hidden>Review another table</button></div>
          </div>
          <div id="hostnameVyosStatus" class="status" role="status"></div>
        </div>
      </details>
      <div id="shortHostnameContext" tabindex="-1" hidden></div>
      <div id="scopedHostnameContext"></div>
      <div id="scopedHostnameStatus" class="status" role="status"></div>
      <form id="scopedHostnameDecision" hidden>
        <label>Decision reason <input id="scopedHostnameReason" maxlength="500" required></label>
        <label id="scopedHostnameReplaceLabel" hidden><input id="scopedHostnameReplace" type="checkbox" style="width:auto"> Replace the previously approved name</label>
        <div class="actions"><button type="submit" value="approved">Approve scoped name</button><button type="submit" class="secondary" value="declined">Decline suggestion</button><button type="button" id="scopedHostnameReload" class="secondary">Reload review</button></div>
      </form>
      <details id="scopedHostnameHistory" class="collector">
        <summary data-guide-key="scopedHostnameHistory">Scoped decision history</summary>
        <div class="collector-body">
          <form id="scopedHistoryFilter" class="actions">
            <label>Filter by IP address <input id="scopedHistoryAddress" maxlength="64" placeholder="Any address"></label>
            <button type="submit" class="secondary">Find decisions</button>
          </form>
          <div id="scopedHistoryStatus" class="status" role="status"></div>
          <div id="scopedHistoryRows"></div>
          <button type="button" id="scopedHistoryMore" class="secondary" hidden>Load more decisions</button>
        </div>
      </details>
    </section>
    <section id="hostnameReview" class="panel">
      <div class="controls">
        <div><label for="hostnameInventoryScope">Network Scope</label><select id="hostnameInventoryScope"><option value="">Loading scopes…</option></select></div>
        <div><label for="hostnameInventorySearch">Find an IP or hostname</label><input id="hostnameInventorySearch" type="search" maxlength="200"></div>
        <div><label for="hostnameInventoryFilter">Show</label><select id="hostnameInventoryFilter"><option value="all">All observed IPs</option><option value="unnamed">No name observed</option><option value="conflict">Needs review</option></select></div>
      </div>
      <p class="hint" data-guide-heading="Why address counts differ" data-guide-note="Each IP counts once in the selected scope, even without a name. Older scans, Arkime sessions, device interfaces and DNS answers can add addresses absent from Host Inventory. Choose Evidence on a row to check its sources and dates. Needs review keeps an earlier approval in history while the current identity is uncertain.">Each IP counts once in this scope, including unnamed addresses. Open Evidence for sources and dates.</p>
      <div id="hostnameInventoryStatus" class="status" role="status"></div>
      <div class="table-wrap" data-nct-table-mode="contained" role="region" tabindex="0" aria-label="Scoped hostname table">
        <table id="hostnameInventoryTable"><thead><tr><th scope="col">IP address</th><th scope="col">Selected hostname</th><th scope="col">Name evidence</th><th scope="col">Actions</th></tr></thead><tbody id="hostnameInventoryRows"></tbody></table>
      </div>
      <div class="actions"><button id="hostnameInventoryPrevious" type="button" class="secondary" disabled>Previous</button><button id="hostnameInventoryNext" type="button" class="secondary" disabled>Next</button></div>
      <dialog id="hostnameInventoryDetail" aria-labelledby="hostnameInventoryDetailTitle">
        <h2 id="hostnameInventoryDetailTitle">Name evidence</h2>
        <p id="hostnameInventoryEndpoint" class="hint"></p>
        <div id="hostnameInventoryDetailStatus" class="status" role="status"></div>
        <details id="hostnameInventoryDetailSources">
          <summary>Observations and sources</summary>
          <ul id="hostnameInventorySources"></ul>
          <button id="hostnameInventorySourcesMore" type="button" class="secondary" hidden>Show more sources</button>
        </details>
        <p id="hostnameInventoryPrior"></p>
        <form id="hostnameInventoryManual" hidden>
          <p id="hostnameApprovalSource"></p>
          <label for="hostnameInventoryName">Hostname</label><input id="hostnameInventoryName" maxlength="253" autocomplete="off" required>
          <label id="hostnameInventoryReplaceLabel" class="replace-hostname-label" hidden><input id="hostnameInventoryReplace" type="checkbox"><span id="hostnameInventoryReplaceText"></span></label>
          <div class="actions"><button id="hostnameInventorySave" type="submit">Save as selected name</button></div>
        </form>
        <form method="dialog" class="actions"><button class="secondary">Close</button></form>
      </dialog>
      <details id="hostnameInventoryLegacy" class="collector">
      <summary data-guide-key="hostnameInventoryLegacy">Unscoped legacy names</summary>
      <p class="hint"><strong>Unscoped legacy names.</strong> Entries here keep their previous selection and source. Use scoped hostname review to approve names for a specific Network Scope.</p>
      <div class="controls">
        <div><label for="search">Find an IP or hostname</label><input id="search" type="search" placeholder="IP address or any attained name"></div>
        <div><label for="bulkSource">Choose one retained source</label><select id="bulkSource"></select></div>
        <button id="bulkApply" type="button">Use source where available</button>
      </div>
      <div class="actions"><button id="refresh" type="button" class="secondary">Refresh retained evidence</button><span id="visibleCount" class="meta"></span></div>
      <div id="status" class="status" role="status">Loading retained hostname evidence…</div>
      <div class="table-wrap" data-nct-table-mode="contained" role="region" tabindex="0" aria-label="Hostname evidence table"><table><thead><tr><th>IP address</th><th>Nmap</th><th>DHCP / lease</th><th>DNS</th><th>LLDP / CDP</th><th>Configuration</th><th>Operator input</th><th>Selected name</th></tr></thead><tbody id="rows"></tbody></table></div>
      </details>
    </section>
  </main>
<script>
const $=id=>document.getElementById(id),esc=value=>String(value??'').replace(/[&<>"']/g,char=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[char]));
const sourceLabels={nmap:'Nmap',dhcp:'DHCP',dns:'DNS',lldp:'LLDP',cdp:'CDP',config:'Configuration',operator:'Operator',operator_input:'Operator',operator_import:'Operator import'};
let workspace={rows:[],source_counts:{}};
// Native Tab scrolling does not account for the pinned address over the focused cell.
$('rows').addEventListener('focusin',({target})=>{
  const wrap=target.closest('.table-wrap'),row=target.closest('tr');
  if(!wrap||!row)return;
  requestAnimationFrame(()=>{
    if(document.activeElement!==target)return;
    const header=document.querySelector('body>header');
    if(header&&target.getBoundingClientRect().top<header.getBoundingClientRect().bottom)
      target.scrollIntoView({block:'center',inline:'nearest'});
    const box=target.getBoundingClientRect(),left=row.cells[0].getBoundingClientRect().right+6;
    const right=wrap.getBoundingClientRect().left+wrap.clientWidth-6;
    if(box.left<left)wrap.scrollLeft-=Math.ceil(left-box.left);
    else if(box.right>right)wrap.scrollLeft+=Math.ceil(box.right-right);
  });
});
function setStatus(id,message,kind=''){const node=$(id);node.textContent=message;node.className=`status${kind?' '+kind:''}`}
function duration(seconds){if(seconds===null||seconds===undefined)return'';seconds=Number(seconds);if(seconds<=0)return'lease expired';const days=Math.floor(seconds/86400),hours=Math.floor((seconds%86400)/3600),minutes=Math.floor((seconds%3600)/60);return days?`${days}d ${hours}h left`:hours?`${hours}h ${minutes}m left`:`${Math.max(1,minutes)}m left`}
function candidateButton(row,candidate){
  const rawSource=String(row.selected_source||''),selectedSource=rawSource.startsWith('operator')?'operator':rawSource;
  const selected=row.selected_hostname===candidate.hostname&&selectedSource===candidate.source;
  const when=candidate.observed_at?'Observed '+candidate.observed_at:'Observation time unknown';
  const recorded=candidate.recorded_at?(candidate.source==='operator'?'Saved ':'Recorded ')+candidate.recorded_at:'';
  const dates=[when,recorded,candidate.also_undated&&candidate.observed_at?'Also seen without a reliable time':'',candidate.lease_expires_at?'Lease ends '+candidate.lease_expires_at:''].filter(Boolean);
  return `<div class="candidate-entry">
    <button class="candidate${selected?' selected':''}" type="button" aria-label="Select ${esc(candidate.hostname)} for ${esc(row.ip)}" data-ip="${esc(row.ip)}" data-name="${esc(candidate.hostname)}" data-source="${esc(candidate.source)}">${esc(candidate.hostname)}</button>
    ${dates.map(date=>`<small>${esc(date)}</small>`).join('')}
    ${candidate.lease_time_left_seconds!=null?`<small class="lease">${esc(duration(candidate.lease_time_left_seconds))}</small>`:''}
    ${candidate.evidence_url?`<a class="evidence-link" href="${esc(candidate.evidence_url)}" target="_blank" rel="noopener">Open evidence</a>`:''}
    ${candidate.accountability_url?`<a class="evidence-link" href="${esc(candidate.accountability_url)}">PCAP</a>`:''}
  </div>`;
}
function sourceCell(row,sources){
  const review=sources.some(source=>row.review_sources?.includes(source));
  const candidates=sources.flatMap(source=>row.candidates[source]||[]);
  if(!candidates.length)return '<span class="empty">—</span>';
  return (review?'<strong>Choose individually</strong>':'')+candidates.map(candidate=>candidateButton(row,candidate)).join('');
}
function rowSearch(row){return[row.ip,row.selected_hostname,...Object.values(row.candidates).flat().map(item=>item.hostname)].join(' ').toLowerCase()}
function renderRows(){const term=$('search').value.trim().toLowerCase(),visible=workspace.rows.filter(row=>!term||rowSearch(row).includes(term));$('visibleCount').textContent=`${visible.length} of ${workspace.rows.length} IP addresses`;$('rows').innerHTML=visible.length?visible.map(row=>`<tr><td><span class="ip">${esc(row.ip)}</span></td><td>${sourceCell(row,['nmap'])}</td><td>${sourceCell(row,['dhcp'])}</td><td>${sourceCell(row,['dns'])}</td><td>${sourceCell(row,['lldp','cdp'])}</td><td>${sourceCell(row,['config'])}</td><td>${sourceCell(row,['operator'])}<div class="operator-entry"><input data-operator-ip="${esc(row.ip)}" aria-label="Operator hostname for ${esc(row.ip)}" placeholder="Enter hostname"><button type="button" data-save-operator="${esc(row.ip)}" aria-label="Save name for ${esc(row.ip)}">Save</button></div></td><td><span class="selected-name">${esc(row.selected_hostname||'Not selected')}<small>${row.selected_source?`Source: ${esc(sourceLabels[row.selected_source]||row.selected_source)}${row.selection_persisted?' · operator approved':' · suggested'}`:'Choose a name from any source'}</small></span></td></tr>`).join(''):'<tr><td colspan="8" class="empty">No retained IP addresses match this filter.</td></tr>';document.querySelectorAll('.candidate').forEach(button=>button.onclick=()=>saveSelection(button.dataset.ip,button.dataset.name,button.dataset.source));document.querySelectorAll('[data-save-operator]').forEach(button=>button.onclick=()=>{const input=document.querySelector(`[data-operator-ip="${CSS.escape(button.dataset.saveOperator)}"]`);if(input?.value.trim())saveSelection(button.dataset.saveOperator,input.value.trim(),'operator_input')})}
function renderSummary(){const counts=workspace.source_counts||{};$('summaryCards').innerHTML=[[workspace.row_count,'IPs in name workspace'],[workspace.selected_count,'operator-approved'],[counts.nmap||0,'with Nmap names'],[(counts.lldp||0)+(counts.cdp||0),'with LLDP/CDP names']].map(([value,label])=>`<div class="card"><b>${Number(value).toLocaleString()}</b>${esc(label)}</div>`).join('');$('methods').innerHTML=(workspace.methods||[]).map(item=>`<div class="method"><strong>${esc(item.label)}<span class="mode">${item.mode==='device_pull'?'normal pull':item.mode}</span></strong><p>${esc(item.detail)}</p></div>`).join('');const bulk=['nmap','dhcp','dns','lldp','cdp','config'].map(source=>`<option value="${source}"${Number(counts[source]||0)?'':' disabled'}>${esc(sourceLabels[source])} · ${Number(counts[source]||0)-Number(workspace.review_counts?.[source]||0)} available${workspace.review_counts?.[source]?' · '+Number(workspace.review_counts[source])+' need review':''}</option>`).join('');$('bulkSource').innerHTML=bulk;renderRows()}
async function loadWorkspace(message='Loading retained hostname evidence…'){setStatus('status',message);try{const response=await fetch('/api/hostnames'),data=await response.json();if(!response.ok)throw new Error(data.detail||'Hostname evidence could not be loaded');workspace=data;renderSummary();setStatus('status',`Loaded ${Number(data.row_count||0)} IP-centered hostname records without contacting the network.`,'good')}catch(error){setStatus('status',error.message,'bad')}}
async function saveSelection(ip,hostname,source){setStatus('status',`Saving ${hostname} for ${ip}…`);try{const response=await fetch('/api/hostnames/select',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ip,hostname,source})}),data=await response.json();if(!response.ok)throw new Error(data.detail||'Hostname selection could not be saved');await loadWorkspace(`Refreshing ${ip}…`);setStatus('status',`${hostname} is now the approved name for ${ip}.`,'good')}catch(error){setStatus('status',error.message,'bad')}}
async function applySource(){
  const source=$('bulkSource').value,count=Number(workspace.source_counts?.[source]||0);
  if(!source||!count)return;
  const review=Number(workspace.review_counts?.[source]||0);
  if(review===count){setStatus('status','Choose a name individually for each address with uncertain times.');return}
  const revision=workspace.source_revisions?.[source];
  if(!confirm(`Use ${sourceLabels[source]} names for up to ${count-review} IP addresses? This includes filtered-out rows and updates existing selections. Skipped for individual review · ${review}.`))return;
  $('bulkApply').disabled=true;
  setStatus('status','Applying retained '+sourceLabels[source]+' names…');
  try{
    const response=await fetch('/api/hostnames/select-source',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({source,revision})});
    const data=await response.json();
    if(!response.ok)throw new Error(data.detail||'Bulk hostname selection failed');
    await loadWorkspace('Refreshing retained names…');
    setStatus('status',`Approved ${Number(data.updated_count||0)} ${sourceLabels[source]} names. Skipped for individual review · ${Number(data.review_count||0)}.`,'good');
  }catch(error){setStatus('status',error.message,'bad')}finally{$('bulkApply').disabled=false}
}
function download(name,text,type){const link=document.createElement('a');link.href=URL.createObjectURL(new Blob([text],{type}));link.download=name;document.body.appendChild(link);link.click();setTimeout(()=>{URL.revokeObjectURL(link.href);link.remove()},0)}
function templateIps(){return workspace.rows.map(row=>row.ip)}
function csvTemplate(){download('NCT-hostname-template.csv','ip,hostname\r\n'+templateIps().map(ip=>`"${ip}",`).join('\r\n')+'\r\n','text/csv;charset=utf-8')}
function txtTemplate(){download('NCT-hostname-template.txt',['# NCT hostname template','# Enter one hostname after each IP address. Keep one device per line.','# Example: 10.10.10.1 core-router.example.mil',...templateIps().map(ip=>`${ip}\t`)].join('\r\n')+'\r\n','text/plain;charset=utf-8')}
async function importNames(event){event.preventDefault();const file=$('identityFile').files[0];if(!file)return;const body=new FormData();body.append('file',file);setStatus('importStatus','Validating and importing hostname evidence…');try{const response=await fetch('/api/hostnames/import',{method:'POST',body}),data=await response.json();if(!response.ok)throw new Error(data.detail||'Hostname import failed');$('identityFile').value='';const skipped=Number(data.skipped_count||0)+Number(data.duplicate_count||0);setStatus('importStatus',`Retained ${Number(data.retained_count||0)} IP-to-hostname records. ${Number(data.created_count||0)} created, ${Number(data.updated_count||0)} updated${skipped?`, ${skipped} skipped or duplicate rows`:''}.`,'good');await loadWorkspace()}catch(error){setStatus('importStatus',error.message,'bad')}}
async function importServerEvidence(event){event.preventDefault();const file=$('evidenceFile').files[0];if(!file)return;const pcap=$('accountabilityFile').files[0],body=new FormData();body.append('file',file);if(pcap)body.append('accountability',pcap);setStatus('evidenceImportStatus','Validating and retaining DHCP/DNS server evidence…');try{const response=await fetch('/api/hostnames/evidence/import',{method:'POST',body}),data=await response.json();if(!response.ok)throw new Error(data.detail||'Server evidence import failed');$('evidenceFile').value='';$('accountabilityFile').value='';const counts=data.source_counts||{};setStatus('evidenceImportStatus',`Retained ${Number(data.valid_count||0)} records: ${Number(counts.dhcp||0)} DHCP and ${Number(counts.dns||0)} DNS.${data.accountability_url?' Accountability PCAP attached.':''}`,'good');await loadWorkspace()}catch(error){setStatus('evidenceImportStatus',error.message,'bad')}}
async function copyCollectionText(button){const target=$(button.dataset.copyTarget);if(!target)return;try{await navigator.clipboard.writeText(target.textContent);const original=button.textContent;button.textContent='Copied';setTimeout(()=>button.textContent=original,1200)}catch(error){setStatus('evidenceImportStatus','Copy was blocked by the browser. Select the command text and copy it manually.','warn')}}
const dnsPageSize=25;
let dnsOffset=0,dnsRequest=0,dnsImporting=false;
async function loadArkimeDns(offset=0){
  $('arkimeDnsAll').hidden=!focusedDnsEvidence;
  const selected=$('arkimeDnsScope').value,revision=++dnsRequest;
  $('arkimeDnsRows').replaceChildren();
  $('arkimeDnsPrevious').disabled=$('arkimeDnsNext').disabled=true;
  $('arkimeDnsSave').disabled=!selected||dnsImporting;
  if(!selected){setStatus('arkimeDnsReviewStatus','Choose a Network Scope to review saved answers.');return;}
  setStatus('arkimeDnsReviewStatus','Reading retained answers…');
  try{
    const params=new URLSearchParams({scope_id:selected,offset,limit:dnsPageSize});if(focusedDnsEvidence)params.set('evidence_id',focusedDnsEvidence);
    const response=await fetch(`/api/hostnames/arkime-dns?${params}`),data=await response.json();
    if(revision!==dnsRequest)return;
    if(!response.ok)throw new Error(data.detail||'Saved answers could not be loaded');
    dnsOffset=offset;
    $('arkimeDnsRows').innerHTML=data.records.map(record=>`<tr><td>${esc(record.ip)}</td><td>${esc(record.hostname)}<div class="hint">TTL ${esc(record.ttl_seconds)} s</div></td><td>${esc(record.sensor)}<div class="hint">Session start ${esc(record.observed_at||'unknown')} · End ${esc(record.verified_observation_end||'unknown')}</div></td><td><a href="${esc(record.evidence_url)}">Download JSON</a><div class="hint">${esc(record.session_id)}</div>${record.parent_session_url?`<a href="${esc(record.parent_session_url)}">Open parent Sessions record</a>`:''}<div><a href="${esc(scopedHostnameLink(selected,record))}">Review scope</a></div></td></tr>`).join('');
    $('arkimeDnsPrevious').disabled=!offset;
    $('arkimeDnsNext').disabled=!data.has_more;
    const range=data.records.length===1?String(offset+1):`${offset+1}–${offset+data.records.length}`;
    setStatus('arkimeDnsReviewStatus',data.records.length?`Showing saved ${data.records.length===1?'answer':'answers'} ${range}.`:'No saved Arkime DNS answers for this scope.');
  }catch(error){if(revision===dnsRequest)setStatus('arkimeDnsReviewStatus',error.message,'bad');}
}
const linkedDnsEvidence=new URLSearchParams(location.search).get('evidence');
let focusedDnsEvidence=linkedDnsEvidence;
let dnsOptionsRequested=false;
async function initArkimeDns(){
  if(dnsOptionsRequested)return;
  dnsOptionsRequested=true;
  try{
    const {scopes}=await hostnameReviewRequest(inventoryPath());
    $('arkimeDnsScope').replaceChildren(new Option(scopes.length?'Choose a Network Scope':'Create a Network Scope first',''),...scopes.map(scope=>new Option(scope.label,scope.scope_id)));
    const linkedScope=new URLSearchParams(location.search).get('scope');
    if(scopes.some(scope=>scope.scope_id===linkedScope)){
      $('arkimeDnsScope').value=linkedScope;
      await loadArkimeDns();
    }
  }catch{
    dnsOptionsRequested=false;
    $('arkimeDnsScope').replaceChildren(new Option('Network Scopes unavailable',''));
    $('arkimeDnsSave').disabled=true;
    setStatus('arkimeDnsReviewStatus','Network Scopes could not be loaded.','bad');
  }
}
$('arkimeDnsScope').onchange=()=>{focusedDnsEvidence=null;loadArkimeDns()};
$('arkimeDnsAll').onclick=()=>{focusedDnsEvidence=null;loadArkimeDns()};
$('arkimeDnsPrevious').onclick=()=>loadArkimeDns(Math.max(0,dnsOffset-dnsPageSize));
$('arkimeDnsNext').onclick=()=>loadArkimeDns(dnsOffset+dnsPageSize);
$('arkimeDnsForm').onsubmit=async event=>{
  event.preventDefault();
  if(dnsImporting)return;
  const body=new FormData(event.currentTarget);
  dnsImporting=true;
  $('arkimeDnsSave').disabled=true;
  setStatus('arkimeDnsImportStatus','Checking the saved session and retaining usable DNS answers…');
  try{
    const response=await fetch('/api/hostnames/arkime-dns',{method:'POST',body}),data=await response.json();
    if(!response.ok)throw new Error(data.detail||'Arkime DNS import failed');
    $('arkimeDnsFile').value='';
    setStatus('arkimeDnsImportStatus',`Retained ${data.valid_count} IPv4 DNS answer${data.valid_count===1?'':'s'} from ${data.sensor}.`,'good');
    if($('arkimeDnsScope').value===body.get('scope_id'))await loadArkimeDns();
  }catch(error){setStatus('arkimeDnsImportStatus',error.message,'bad');}
  finally{dnsImporting=false;$('arkimeDnsSave').disabled=!$('arkimeDnsScope').value;}
};
function scopedHostnameLink(scope,record){return '/hostnames?'+new URLSearchParams({scope,evidence:record.evidence_id,answer:record.answer_index})+'#scopedHostnameReview';}
const scopedParams=new URLSearchParams(location.search);
let scopedReview=null,scopedRole='',scopedDecisionAttempt=null,editingRule=null;
let scopedHistoryOffset=null,scopedHistoryRequest=0,scopedHistoryDecision='',historyRevision='',historyIP='';
const scopedReviewPath=(id,index)=>`/api/hostnames/scoped-review/${encodeURIComponent(id)}/${encodeURIComponent(index)}`;
async function hostnameReviewRequest(url,options){
  const response=await fetch(url,options),data=await response.json();
  if(!response.ok){const error=new Error(typeof data.detail==='string'?data.detail:'The hostname review request could not be completed.');error.status=response.status;throw error;}
  return data;
}
async function loadHostnameScopeRules(){
  const data=await hostnameReviewRequest('/api/hostnames/scope-rules');
  $('hostnameScopeRuleList').replaceChildren(...data.rules.map(rule=>{
    const item=document.createElement('li'),button=document.createElement('button');
    button.type='button';button.className='secondary';button.textContent=`.${rule.suffix} · ${rule.scope_label||'Removed'} · version ${rule.revision}`;
    button.onclick=()=>{editingRule=rule;$('hostnameRuleSuffix').value='.'+rule.suffix;$('hostnameRuleScope').value=rule.scope_id||'';};
    item.append(button);return item;
  }));
}
async function loadHostnameNetworkOptions(){
  const networks=await hostnameReviewRequest('/api/saved-networks');
  const eligible=networks.filter(item=>item.active&&item.network_scope_association?.scope?.active);
  const select=$('hostnameNetworkSaved');
  $('hostnameNetworkMissing').hidden=Boolean(eligible.length);
  select.replaceChildren(new Option(eligible.length?'Choose a Saved Network':'Add a reviewed Saved Network first',''));
  for(const item of eligible){
    const association=item.network_scope_association;
    const option=new Option(`${item.name} · ${item.cidr} · ${association.scope.label}`,item.saved_network_id);
    option.dataset.association=association.association_id;
    option.dataset.cidr=item.cidr;
    option.dataset.scopeVersion=association.scope.version;
    select.append(option);
  }
}
let hostnameNetworkOptionsLoaded=false;
$('hostnameNetworkImport').ontoggle=async()=>{
  if(!$('hostnameNetworkImport').open||hostnameNetworkOptionsLoaded)return;
  try{await loadHostnameNetworkOptions();hostnameNetworkOptionsLoaded=true;}
  catch(error){setStatus('hostnameNetworkStatus',error.message,'bad');}
};
let vyosReview=null,vyosPage=0,vyosCanWrite=false,vyosSaving=false,vyosRevision=0;
const vyosPageSize=25;
const vyosArpFormat='vyos-ipv4-arp-v1';
function configureVyosSource(){
  const arp=$('hostnameVyosFormat').value===vyosArpFormat;
  const offset=$('hostnameVyosOffset').querySelector('input');
  $('hostnameVyosOffset').hidden=arp;offset.disabled=arp;offset.required=!arp;
  $('hostnameVyosForm').elements.captured_at.required=!arp;
  $('hostnameVyosCaptureLabel').textContent=arp?'Snapshot time with offset (optional)':'Capture time with offset';
  $('hostnameVyosPreview').textContent=arp?'Preview ARP table':'Preview lease table';
  $('hostnameVyosGuide').textContent=arp?'Use saved show ip neighbors output. A verified snapshot time and direct local interface support MAC comparison.':'Use a saved IPv4 lease table and verify its capture time and clock.';
}
function clearVyosPreview(){
  vyosRevision+=1;vyosReview=null;
  $('hostnameVyosReview').hidden=true;$('hostnameVyosVerified').checked=false;
  setStatus('hostnameVyosStatus','');
}
function renderVyosRows(){
  const start=vyosPage*vyosPageSize;
  const arp=vyosReview.format===vyosArpFormat;
  const group=arp?'interface':'pool';
  const proposed=new Map(Array.from($('hostnameVyosPools').querySelectorAll('fieldset')).map(box=>[
    box.dataset.pool,{option:box.querySelector('select').selectedOptions[0],
      segment:box.querySelector('input').value.trim().toLowerCase(),direct:Boolean(box.querySelector('input[type=checkbox]')?.checked)},
  ]));
  const rows=vyosReview.rows.slice(start,start+vyosPageSize);
  $('hostnameVyosRows').innerHTML=rows.map(row=>{
    const line=row.reported_line!==undefined
      ? '<details><summary>Original line '+esc(row.ordinal)+'</summary><pre style="overflow:auto">'+esc(row.reported_line)+'</pre></details>'
      : '<a target="_blank" rel="noopener" href="/api/hostnames/vyos-leases/'+encodeURIComponent(vyosReview.evidence_id)+'/lines/'+row.ordinal+'">Original line '+esc(row.ordinal)+'</a>';
    const binding=vyosReview.groups[row.pool],change=proposed.get(row.pool),option=change?.option;
    const confirmed=binding?.current&&option?.value===binding.saved_network_id&&
      option?.dataset.association===binding.association_id&&Number(option?.dataset.scopeVersion)===binding.scope_version&&
      change.segment===binding.segment&&(!arp||change.direct===Boolean(binding.direct));
    const shortName=vyosReview.evidence_id&&row.hostname&&!row.hostname.includes('.');
    const issue=(shortName?'Needs review · short hostname':row.issue)||(confirmed?(arp?
      (binding.direct?'Available for MAC comparison at the snapshot time.':'Needs review · Direct local visibility is unverified.'):
      'Eligible for scoped review within the verified time window.'):
      binding?.binding_id&&!binding.current?'The saved association changed. Review and confirm this '+group+' again.':
      option?.value?'Proposed scope. Confirm the '+group+' assignment to use these rows.':'No confirmed scope for this '+group+'.');
    return '<div class="callout"><strong>'+esc(row.ip||'Unknown address')+' · '+esc(arp?(row.mac||'MAC unavailable'):(row.reported_hostname||'Unnamed'))+'</strong>'+
      '<p>'+esc(row.pool||'Unassigned')+' · '+esc(row.state||'Unknown state')+'</p>'+
      (arp?'':'<p>'+esc(row.reported_start||'Unknown start')+' to '+esc(row.reported_end||'Unknown expiry')+'</p>')+
      '<p>'+esc(issue)+'</p>'+line+(shortName?
        ' <button type="button" class="secondary" data-dns-lease-line="'+esc(row.ordinal)+'">Review DNS match</button>':'')+'</div>';
  }).join('');
  $('hostnameVyosPrevious').disabled=vyosPage===0;
  $('hostnameVyosNext').disabled=start+vyosPageSize>=vyosReview.rows.length;
}
async function renderVyosReview(data,revision=vyosRevision){
  if(!hostnameNetworkOptionsLoaded){
    await loadHostnameNetworkOptions();hostnameNetworkOptionsLoaded=true;
  }
  if(revision!==vyosRevision)return;
  vyosReview=data;vyosPage=0;
  const arp=data.format===vyosArpFormat;
  $('hostnameVyosReview').hidden=false;
  const original=$('hostnameVyosOriginal');original.hidden=!data.evidence_url;
  original.href=data.evidence_url||'#';
  $('hostnameVyosSummary').textContent=data.rows.length+' source rows · '+(data.captured_at?'captured '+data.captured_at:'snapshot time unknown')+
    (data.utc_offset?' · source offset '+data.utc_offset:'')+(data.authority?' · '+data.authority:'')+'.';
  $('hostnameVyosDnsHint').hidden=arp;
  const template=$('hostnameNetworkSaved');
  $('hostnameVyosMissing').hidden=!vyosCanWrite||template.options.length>1;
  $('hostnameVyosPools').replaceChildren(...Object.entries(data.groups).map(([pool,binding])=>{
    const box=document.createElement('fieldset');box.dataset.pool=pool;
    const legend=document.createElement('legend');legend.textContent=pool;box.append(legend);
    const network=document.createElement('label');network.textContent='Reviewed Saved Network';
    const select=template.cloneNode(true);select.removeAttribute('id');select.removeAttribute('name');
    if(!select.options.length)select.append(new Option('Leave unassigned',''));
    select.options[0].textContent='Leave unassigned';
    if(binding?.saved_network_id)select.value=binding.saved_network_id;
    if(binding?.saved_network_id)select.options[0].disabled=true;
    select.disabled=!vyosCanWrite;network.append(select);
    const segmentLabel=document.createElement('label');segmentLabel.textContent='Reviewed local segment';
    const segment=document.createElement('input');segment.maxLength=200;segment.value=binding?.segment||'';
    segment.placeholder='Network or VLAN served by this '+(arp?'interface':'pool');
    segment.disabled=!vyosCanWrite;segmentLabel.append(segment);
    box.append(network,segmentLabel);
    if(arp){
      const local=document.createElement('label');
      const checkbox=document.createElement('input');checkbox.type='checkbox';
      checkbox.checked=Boolean(binding?.direct);checkbox.disabled=!vyosCanWrite;
      checkbox.onchange=()=>{$('hostnameVyosVerified').checked=false;$('hostnameVyosSave').disabled=true;renderVyosRows();};
      local.append(checkbox,' Direct local visibility confirmed (optional)');box.append(local);
    }
    if(binding?.saved_network_id&&(!binding.current||!select.value)){
      const hint=document.createElement('p');hint.className='hint';hint.textContent='The saved scope is unavailable. Select its corrected Saved Network to review it again.';box.append(hint);
    }
    select.onchange=()=>{$('hostnameVyosVerified').checked=false;$('hostnameVyosSave').disabled=true;renderVyosRows();};
    segment.oninput=()=>{$('hostnameVyosVerified').checked=false;$('hostnameVyosSave').disabled=true;renderVyosRows();};
    return box;
  }));
  $('hostnameVyosVerified').checked=false;$('hostnameVyosSave').disabled=true;
  $('hostnameVyosReason').value='';
  $('hostnameVyosReasonLabel').hidden=!data.evidence_id||!vyosCanWrite;
  $('hostnameVyosHistory').hidden=!data.history?.length;
  $('hostnameVyosHistoryRows').innerHTML=(data.history||[]).map(row=>
    '<li><strong>'+esc(row.pool)+'</strong> · '+esc(row.scope_label)+' · '+esc(row.network_label)+' · '+esc(row.segment)+
    '<p>'+esc(row.reviewed_by)+' · '+esc(row.reviewed_at)+' · '+esc(row.reason)+'</p></li>').join('');
  $('hostnameVyosVerifyLabel').hidden=!vyosCanWrite;
  $('hostnameVyosSave').hidden=!vyosCanWrite;
  $('hostnameVyosSave').textContent=data.evidence_id?'Save reviewed scope assignments':arp?'Save ARP table':'Save reviewed lease table';
  $('hostnameVyosAnother').hidden=!data.evidence_id||!vyosCanWrite;
  $('hostnameVyosSource').hidden=Boolean(data.evidence_id);
  renderVyosRows();
}
$('hostnameVyosPrevious').onclick=()=>{vyosPage-=1;renderVyosRows();};
$('hostnameVyosNext').onclick=()=>{vyosPage+=1;renderVyosRows();};
$('hostnameVyosRows').onclick=event=>{
  const button=event.target.closest('[data-dns-lease-line]');
  if(!button||!vyosReview?.evidence_id)return;
  shortHostnameSelection={id:vyosReview.evidence_id,ordinal:Number(button.dataset.dnsLeaseLine)};
  void loadScopedHostnameReview({focus:true});
};
$('hostnameVyosVerified').onchange=()=>{$('hostnameVyosSave').disabled=!$('hostnameVyosVerified').checked||vyosSaving;};
$('hostnameVyosForm').oninput=clearVyosPreview;
$('hostnameVyosFormat').onchange=configureVyosSource;
$('hostnameVyosAnother').onclick=()=>{
  $('hostnameVyosForm').reset();configureVyosSource();clearVyosPreview();
  $('hostnameVyosSource').hidden=false;$('hostnameVyosFormat').focus();
};
$('hostnameVyosForm').onsubmit=async event=>{
  event.preventDefault();
  clearVyosPreview();const revision=vyosRevision;
  const button=event.submitter;button.disabled=true;
  setStatus('hostnameVyosStatus','Reading the saved table…');
  try{
    const data=await hostnameReviewRequest('/api/hostnames/vyos-leases/preview',{method:'POST',body:new FormData(event.currentTarget)});
    if(revision!==vyosRevision)return;
    await renderVyosReview(data,revision);
    if(revision===vyosRevision)setStatus('hostnameVyosStatus','Choose a Saved Network for each '+(data.format===vyosArpFormat?'interface':'pool')+' you can verify.','good');
  }catch(error){if(revision===vyosRevision)setStatus('hostnameVyosStatus',error.message,'bad');}
  finally{button.disabled=false;}
};
$('hostnameVyosSave').onclick=async ()=>{
  if(!vyosReview||!$('hostnameVyosVerified').checked||vyosSaving)return;
  const reason=$('hostnameVyosReason').value.trim();
  if(vyosReview.evidence_id&&!reason){
    setStatus('hostnameVyosStatus','Enter a reason for the scope correction.','bad');
    $('hostnameVyosReason').focus();return;
  }
  const groups=[];
  for(const box of $('hostnameVyosPools').querySelectorAll('fieldset')){
    const option=box.querySelector('select').selectedOptions[0],segment=box.querySelector('input').value.trim();
    if(!option?.value)continue;
    if(!segment){setStatus('hostnameVyosStatus','Enter the reviewed segment for '+box.dataset.pool+'.','bad');return;}
    groups.push({pool:box.dataset.pool,segment,saved_network_id:option.value,cidr:option.dataset.cidr,
      association_id:option.dataset.association,scope_version:Number(option.dataset.scopeVersion),
      expected_binding_id:vyosReview.groups[box.dataset.pool]?.binding_id||'',
      direct:Boolean(box.querySelector('input[type=checkbox]')?.checked)});
  }
  const review={reviewed:true,groups,reason};
  vyosSaving=true;$('hostnameVyosSave').disabled=true;
  const disabled=Array.from($('hostnameVyosPools').querySelectorAll('fieldset'));
  disabled.forEach(fieldset=>{fieldset.disabled=true;});
  setStatus('hostnameVyosStatus','Saving the reviewed evidence…');
  try{
    const endpoint='/api/hostnames/vyos-leases';
    let saved;
    if(vyosReview.evidence_id){
      saved=await hostnameReviewRequest(endpoint+'/'+encodeURIComponent(vyosReview.evidence_id),
        {method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify(review)});
    }else{
      const body=new FormData($('hostnameVyosForm'));$('hostnameVyosSource').disabled=true;
      body.set('preview_sha256',vyosReview.sha256);body.set('review',JSON.stringify(review));
      saved=await hostnameReviewRequest(endpoint,{method:'POST',body});
    }
    await renderVyosReview(saved);
    inventoryNeedsRefresh=true;
    setStatus('hostnameVyosStatus','Original and scope assignments saved.','good');
    await loadScopedHostnameReview();
  }catch(error){
    $('hostnameVyosVerified').checked=false;
    setStatus('hostnameVyosStatus',error.message,'bad');
  }finally{
    vyosSaving=false;$('hostnameVyosSource').disabled=false;
    disabled.forEach(fieldset=>{fieldset.disabled=false;});
    $('hostnameVyosSave').disabled=!$('hostnameVyosVerified').checked;
  }
};
$('hostnameNetworkTemplate').onclick=()=>{
  const link=document.createElement('a');
  link.download='nct-dhcp-arp-evidence.csv';
  const url=URL.createObjectURL(new Blob([
    'source,authority,segment,ip,hostname,mac,valid_from,valid_until,clock_basis,state\n',
  ],{type:'text/csv'}));
  link.href=url;link.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
};
$('hostnameNetworkImportForm').onsubmit=async event=>{
  event.preventDefault();
  const form=event.currentTarget,button=event.submitter;
  const option=$('hostnameNetworkSaved').selectedOptions[0];
  if(!option?.dataset.association)return;
  const body=new FormData(form);
  body.set('association_id',option.dataset.association);
  body.set('cidr',option.dataset.cidr);
  button.disabled=true;
  setStatus('hostnameNetworkStatus','Saving original evidence…');
  try{
    const saved=await hostnameReviewRequest('/api/hostnames/network-evidence',{method:'POST',body});
    inventoryNeedsRefresh=true;
    void initHostnameInventory();
    form.reset();
    setStatus('hostnameNetworkStatus',`Retained ${saved.record_count} source records.`,'good');
    await loadScopedHostnameReview();
  }catch(error){
    setStatus('hostnameNetworkStatus',error.message,'bad');
    if(error.status===409){
      try{await loadHostnameNetworkOptions();}
      catch{hostnameNetworkOptionsLoaded=false;}
    }
  }finally{button.disabled=false;}
};
const inventorySize=25;
let inventoryInit, inventoryRequest=0, inventoryOffset=0, inventoryRevision='', inventoryTimer, canManualName=false;
let inventoryNeedsRefresh=false;
let inventoryDetailRequest=0, inventoryDetail=null, inventoryAttempt=null, inventorySourceOffset=0;
const scopedRequestId=()=>[...crypto.getRandomValues(new Uint8Array(16))].map(value=>value.toString(16).padStart(2,'0')).join('');
const inventoryScope=()=>$('hostnameInventoryScope').value;
const inventoryPath=ip=>'/api/hostnames/inventory'+(ip?'/'+encodeURIComponent(ip):'');
const inventoryTime=value=>value||'Time unknown';
async function initHostnameInventory(){
  if(location.hash!=='#hostnameReview')return;
  if(inventoryInit){
    if(inventoryNeedsRefresh){
      inventoryNeedsRefresh=false;
      await inventoryInit;
      await loadHostnameInventory();
    }
    return inventoryInit;
  }
  inventoryNeedsRefresh=false;
  inventoryInit=(async()=>{
    const data=await hostnameReviewRequest(inventoryPath());
    canManualName=data.can_name;
    const scope=$('hostnameInventoryScope');
    scope.replaceChildren(new Option('Choose a Network Scope',''),...data.scopes.map(item=>new Option(item.label,item.scope_id)));
    const preferred=scopedParams.get('scope')||data.preferred_scope||(data.scopes.length===1?data.scopes[0].scope_id:'');
    if(data.scopes.some(item=>item.scope_id===preferred))scope.value=preferred;
    await loadHostnameInventory();
  })().catch(error=>{inventoryInit=null;setStatus('hostnameInventoryStatus',error.message,'bad');});
}
function inventoryRow(item,scope){
  const selection=item.selection;
  const assessment=selection?.assessment||item.assessment;
  const selected=assessment?'Needs review':selection?.status==='approved'?'<a href="'+esc(selection.review_url)+'">'+esc(selection.hostname)+'</a>':
    item.name_count?'No name selected':'No name observed';
  const provenance=assessment||(selection?.status==='suspended'?'Previous name needs review':selection?.source==='manual'?'Operator entry':selection?'Approved from evidence':'');
  const names=item.name_count?item.name_count+' observed '+(item.name_count===1?'name':'names'):'Saved address evidence';
  const details='<button type="button" class="secondary" data-hostname-detail="'+esc(item.ip)+'" aria-label="Evidence for '+esc(item.ip)+'">Evidence</button>';
  const manual=canManualName&&scope.active?'<button type="button" class="secondary" data-hostname-name="'+esc(item.ip)+'" aria-label="Add manual name for '+esc(item.ip)+'">Add manual name</button>':'';
  return '<tr><td><strong'+(item.ip.includes(':')?'':' class="hostname-ipv4"')+'>'+esc(item.ip)+'</strong><small>'+esc(scope.label)+'</small></td><td>'+selected+
    '<small>'+esc(provenance)+'</small></td><td>'+esc(names)+
    '<small>Latest evidence<br>'+esc(inventoryTime(item.last_observed)).replace('T','<wbr>T')+'</small></td>'+
    '<td><div class="actions">'+details+manual+'</div></td></tr>';
}
async function loadHostnameInventory(offset=0,refreshed=false){
  const request=++inventoryRequest,scope=inventoryScope(),previous=$('hostnameInventoryPrevious'),next=$('hostnameInventoryNext');
  const root=$('hostnameInventoryRows');
  if(!offset)inventoryRevision='';
  previous.disabled=next.disabled=true;
  root.replaceChildren();
  if(!scope){setStatus('hostnameInventoryStatus','Choose a Network Scope to see its saved IPs.');return;}
  setStatus('hostnameInventoryStatus','Loading saved IPs and names…');
  const params=new URLSearchParams({scope_id:scope,offset,limit:inventorySize,search:$('hostnameInventorySearch').value.trim(),filter:$('hostnameInventoryFilter').value});
  if(inventoryRevision)params.set('revision',inventoryRevision);
  try{
    const data=await hostnameReviewRequest(inventoryPath()+'?'+params);
    if(request!==inventoryRequest)return;
    inventoryOffset=offset;inventoryRevision=data.revision;
    root.innerHTML=data.items.map(item=>inventoryRow(item,data.scope)).join('');
    previous.disabled=!offset;next.disabled=!data.has_more;
    setStatus('hostnameInventoryStatus',(refreshed?'Evidence changed. Back on page one. ':'')+(data.total?'Showing '+(offset+1)+'–'+(offset+data.items.length)+' of '+data.total+' IPs in '+data.scope.label+'.':'No retained IPs match these filters.'));
  }catch(error){
    if(request!==inventoryRequest)return;
    if(offset&&error.status===409){await loadHostnameInventory(0,true);return;}
    setStatus('hostnameInventoryStatus',error.message,'bad');
  }
}
function renderInventorySources(sources,append){
  const root=$('hostnameInventorySources');
  if(!append)root.replaceChildren();
  for(const item of sources){
    const dates=item.started_at?[item.started_at,item.observed_at]:[item.observed_at];
    const when=dates.map(value=>'<time>'+esc(inventoryTime(value))+'</time>').join(' –<br>');
    const names=item.names.join(', '),macs=(item.macs||[]).join(', ');
    const note=item.reviewed_source?'Approval source':item.presence&&item.presence!=='confirmed'?'Presence unconfirmed':'';
    const row=document.createElement('li');
    row.innerHTML='<div>'+when+'<small>'+esc(item.source_label)+'</small></div>'+
      '<div><strong>'+esc(names||'No name observed')+'</strong>'+(note?'<small>'+esc(note)+'</small>':'')+'</div>'+
      '<code>'+esc(macs||'—')+'</code><div><a href="'+esc(item.source_url)+'" aria-label="'+esc('View source · '+item.source_label+' · '+(names||inventoryTime(item.observed_at)))+'">View source</a>'+
      (item.review_url?'<br><a href="'+esc(item.review_url)+'">Review scoped answer</a>':'')+'</div>';
    root.append(row);
  }
}
async function openHostnameInventoryDetail(ip,manual,draft=''){
  const request=++inventoryDetailRequest,scope=inventoryScope(),dialog=$('hostnameInventoryDetail');
  inventoryDetail=null;inventoryAttempt=null;inventorySourceOffset=0;
  $('hostnameInventoryDetailTitle').textContent=manual?'Add manual name':'Review an address over time';
  $('hostnameInventoryEndpoint').textContent=ip+' · '+$('hostnameInventoryScope').selectedOptions[0].textContent;
  $('hostnameInventoryManual').hidden=true;$('hostnameInventorySave').disabled=false;
  $('hostnameInventoryName').value=draft;$('hostnameInventoryReplace').checked=false;
  $('hostnameInventoryPrior').replaceChildren();$('hostnameInventorySources').replaceChildren();
  $('hostnameInventorySourcesMore').hidden=true;$('hostnameInventoryDetailSources').open=!manual;
  setStatus('hostnameInventoryDetailStatus','Loading retained evidence…');
  if(!dialog.open)dialog.showModal();
  try{
    const review=await hostnameReviewRequest(inventoryPath(ip)+'?'+new URLSearchParams({scope_id:scope}));
    if(request!==inventoryDetailRequest||!dialog.open)return;
    inventoryDetail={ip,scope,review};
    renderInventorySources(review.sources,false);
    $('hostnameInventorySourcesMore').disabled=false;
    $('hostnameInventorySourcesMore').hidden=!review.has_more;
    if(review.previous)$('hostnameInventoryPrior').innerHTML='Approval history · <a href="'+esc(review.previous.review_url)+'">'+esc(review.previous.hostname)+'</a> · Reviewed '+esc(review.previous.recorded_at);
    $('hostnameInventoryReplaceLabel').hidden=!review.previous;
    $('hostnameInventoryReplaceText').textContent=(review.previous?.status==='approved'?'Replace selected name ':'Replace the earlier approval for ')+(review.previous?.hostname||'');
    const anchor=review.approval_source;
    $('hostnameApprovalSource').innerHTML=anchor?'Approval will use <a href="'+esc(anchor.source_url)+'">'+esc(anchor.source_label)+'</a> · '+
      esc([inventoryTime(anchor.observed_at),...anchor.names,...anchor.macs].join(' · ')):'';
    $('hostnameInventoryManual').hidden=!(manual&&canManualName&&review.review_token);
    setStatus('hostnameInventoryDetailStatus',manual&&!review.review_token?'A verified saved source is required before naming this IP.':
      review.assessment?'Needs review · '+review.assessment:review.previous?.status==='suspended'?'Previous name suspended':'');
    if(!$('hostnameInventoryManual').hidden)$('hostnameInventoryName').focus();
  }catch(error){if(request===inventoryDetailRequest)setStatus('hostnameInventoryDetailStatus',error.message,'bad');}
}
$('hostnameInventoryScope').onchange=$('hostnameInventoryFilter').onchange=()=>{clearTimeout(inventoryTimer);void loadHostnameInventory();};
$('hostnameInventorySearch').oninput=()=>{clearTimeout(inventoryTimer);inventoryTimer=setTimeout(loadHostnameInventory,180);};
$('hostnameInventoryPrevious').onclick=()=>loadHostnameInventory(Math.max(0,inventoryOffset-inventorySize));
$('hostnameInventoryNext').onclick=()=>loadHostnameInventory(inventoryOffset+inventorySize);
$('hostnameInventoryRows').onclick=event=>{
  const button=event.target.closest('[data-hostname-detail],[data-hostname-name]');
  if(button)void openHostnameInventoryDetail(button.dataset.hostnameName||button.dataset.hostnameDetail,Boolean(button.dataset.hostnameName));
};
$('hostnameInventoryDetail').onclose=()=>{inventoryDetailRequest++;inventoryDetail=null;};
$('hostnameInventorySourcesMore').onclick=async event=>{
  if(!inventoryDetail)return;
  const button=event.currentTarget,detail=inventoryDetail,offset=inventorySourceOffset+25;
  button.disabled=true;
  try{
    const page=await hostnameReviewRequest(inventoryPath(detail.ip)+'?'+new URLSearchParams({scope_id:detail.scope,offset}));
    if(detail!==inventoryDetail)return;
    if(page.identity_revision!==detail.review.identity_revision){
      button.hidden=true;$('hostnameInventoryManual').hidden=true;
      setStatus('hostnameInventoryDetailStatus','Evidence changed. Close and reopen this address.','bad');return;
    }
    renderInventorySources(page.sources,true);inventorySourceOffset=offset;button.hidden=!page.has_more;
  }catch(error){if(detail===inventoryDetail)setStatus('hostnameInventoryDetailStatus',error.message,'bad');}
  finally{button.disabled=false;}
};
$('hostnameInventoryManual').onsubmit=async event=>{
  event.preventDefault();
  if(!inventoryDetail)return;
  const detail=inventoryDetail, button=$('hostnameInventorySave');
  const body={scope_id:detail.scope,hostname:$('hostnameInventoryName').value.trim(),review_token:detail.review.review_token,replace:$('hostnameInventoryReplace').checked};
  const identity=JSON.stringify(body);
  if(inventoryAttempt?.identity!==identity)inventoryAttempt={identity,id:scopedRequestId()};
  button.disabled=true;
  setStatus('hostnameInventoryDetailStatus','Saving manual hostname…');
  try{
    await hostnameReviewRequest(inventoryPath(detail.ip),{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({...body,request_id:inventoryAttempt.id})});
    $('hostnameInventoryDetail').close();
    if($('hostnameInventoryFilter').value==='unnamed')$('hostnameInventoryFilter').value='all';
    await loadHostnameInventory(inventoryOffset);
    setStatus('hostnameInventoryStatus','Saved '+body.hostname+' in '+detail.review.scope.label+'.','good');
    const updated=[...$('hostnameInventoryRows').querySelectorAll('[data-hostname-name]')].find(item=>item.dataset.hostnameName===detail.ip);
    (updated||$('hostnameInventorySearch')).focus();
  }catch(error){
    if(error.status===409&&detail===inventoryDetail&&!error.message.startsWith('Confirm replacing')){
      await openHostnameInventoryDetail(detail.ip,true,body.hostname);
    }
    if($('hostnameInventoryDetail').open)setStatus('hostnameInventoryDetailStatus',error.message,'bad');
  }finally{button.disabled=false;}
};
let legacyLoaded=false;
function initHostnamePanel(){
  if(!location.hash||location.hash==='#hostnameOverview'||$('hostnameInventoryLegacy').open){
    if(!legacyLoaded){legacyLoaded=true;void loadWorkspace();}
  }
  void initHostnameInventory();
}
$('hostnameInventoryLegacy').ontoggle=initHostnamePanel;
function renderScopedHostnameReview(review){
  const answer=review.answer,rule=review.rule;
  const renderSupport=item=>`<li><strong>${esc(item.scope_label)}</strong> · ${esc(item.names.join(', ') || 'No reported name')} · <a href="${esc(item.source.source_url)}">${esc(item.source.label)}</a>${item.macs.length?`<div class="hint">Endpoint MAC evidence ${esc(item.macs.map(mac=>mac.mac+(mac.locally_administered?' (locally administered)':'')).join(', '))}</div>`:''}</li>`;
  $('scopedHostnameContext').innerHTML=`<h3>${esc(answer.hostname)} · ${esc(answer.ip)}</h3>
    <p>Captured in <strong>${esc(answer.capture_scope.label)}</strong> · version ${esc(answer.capture_scope.version)} · ${esc(answer.sensor)}</p>
    <p class="hint">DNS session started ${esc(answer.observed_at||'unknown')} · ${answer.verified_observation_end?'ended '+esc(answer.verified_observation_end):'Needs review · full time window unavailable'}</p>
    <p>${rule?`Suggested scope <strong>${esc(rule.scope_label)}</strong> · rule .${esc(rule.suffix)}`:'Needs review · no active suffix rule'}</p>
    <p><a href="${esc(answer.evidence_url)}">Original JSON</a>${answer.parent_session_url?` · <a href="${esc(answer.parent_session_url)}">Parent Sessions record</a>`:''}</p>
    ${review.supporting.length?`<h3>Supporting scoped evidence</h3><ul>${review.supporting.map(renderSupport).join('')}</ul>`:review.network_evidence?.supporting.length?'':'<p class="hint">No retained evidence supports this name, address, and time in the suggested scope.</p>'}
    ${review.conflicting.length?`<h3>Conflicting evidence</h3><ul>${review.conflicting.map(renderSupport).join('')}</ul>`:''}
    ${renderNetworkHostnameEvidence(review.network_evidence)}
    ${review.unavailable_source_count?`<p class="hint">Approval is paused because ${esc(review.unavailable_source_count)} retained source records could not be verified.</p>`:''}
    ${review.previous?`<p>Previous approval <a href="${esc(review.previous.review_url)}">${esc(review.previous.hostname)}</a></p>`:''}
    ${Object.values(answer.link_participant_macs).flat().length?`<details><summary>MACs seen on the captured link</summary><p class="hint">These addresses describe the session participants. Endpoint MAC evidence appears only with its supporting scoped record.</p><p>Source ${esc(answer.link_participant_macs.source.join(', ')||'unknown')} · Destination ${esc(answer.link_participant_macs.destination.join(', ')||'unknown')}</p></details>`:''}`;
  const form=$('scopedHostnameDecision');form.hidden=!rule||scopedRole==='viewer';
  form.querySelector('[value="approved"]').disabled=!review.approve_ready;
  form.querySelector('[value="declined"]').disabled=false;
  $('scopedHostnameReplaceLabel').hidden=!review.previous||review.previous.hostname===answer.hostname;
  $('scopedHostnameReplace').checked=false;
}
function renderShortHostnameMatch(match){
  const lease=match.lease;
  const row=$('shortHostnameContext');
  row.hidden=false;
  row.innerHTML=`<h3>Review DNS match · ${esc(lease.hostname)} · ${esc(lease.ip)}</h3>
    <p>Pool ${esc(lease.pool)} · ${esc(lease.binding?.scope_label||'Scope needs review')}${lease.binding?.segment?` · ${esc(lease.binding.segment)}`:''}</p>
    <p class="hint">Lease window ${esc(lease.valid_from||'Unknown start')} to ${esc(lease.valid_until)} (capture)</p>
    <p><a target="_blank" rel="noopener" href="${esc(lease.source_line_url)}">Original lease line ${esc(lease.ordinal)}</a></p>
    ${match.issue?`<p>${esc(match.issue)}</p>`:''}
    ${match.candidates.length?`<details ${match.review?'':'open'}><summary>Saved DNS candidates (${match.candidates.length} full names)</summary>
    <ul>${match.candidates.map(candidate=>`<li><strong>${esc(candidate.answer.hostname)}</strong> · ${esc(candidate.issue||'Supported in this scope')}
      <ul>${candidate.originals.map((original,index)=>`<li><a href="${esc(original.evidence_url)}">Original DNS answer${candidate.originals.length>1?' '+(index+1):''}</a>
        · <a href="${esc(original.parent_session_url)}">Parent Sessions record</a>${original.observed_at?` · ${esc(original.observed_at)}`:''}</li>`).join('')}</ul>
      ${candidate.conflicting.length?`<ul>${candidate.conflicting.map(item=>`<li><a href="${esc(item.source.source_url)}">${esc(item.source.label)}</a> · ${esc(item.scope_label)} · ${esc(item.names.join(', ') || 'No reported name')}</li>`).join('')}</ul>`:''}
      ${match.review?'':renderNetworkHostnameEvidence(candidate.network_evidence)}</li>`).join('')}</ul></details>`:''}`;
}
function renderNetworkHostnameEvidence(evidence,unavailableSource=''){
  if(!evidence)return '';
  const snapshots=[...evidence.corroborating,...evidence.uncertain].filter(row=>row.interface);
  const groups=[
    ['Supporting DHCP leases',evidence.supporting],['Corroborating local ARP',evidence.corroborating.filter(row=>!row.interface)],
    ['Conflicting DHCP or ARP',evidence.conflicting],['DHCP or ARP needing review',evidence.uncertain.filter(row=>!row.interface)],
  ];
  const renderRows=rows=>`<ul>${rows.map(row=>`
    <li>${!row.source_url||row.source_url===unavailableSource?`Original ${esc(row.source.toUpperCase())} export unavailable · row ${esc(row.ordinal)}`:
      `<a href="${esc(row.source_url)}">Original ${esc(row.source.toUpperCase())} export</a> ·
      ${row.source_line_url?'<a target="_blank" rel="noopener" href="'+esc(row.source_line_url)+'">Original line '+esc(row.ordinal)+'</a>':'row '+esc(row.ordinal)}`}
    <div>${esc(row.scope_label)} · ${esc(row.network_label||'Saved Network')} · ${esc(row.authority)} · ${esc(row.segment)}</div>
    <div class="hint">${esc([row.hostname,row.mac,row.interface,row.captured_at,row.valid_from,row.valid_until,row.clock_basis].filter(Boolean).join(' · '))}</div>
    ${row.issue?`<div class="hint">${esc(row.issue)}</div>`:row.interface?'<div class="hint">MAC agrees in the saved snapshot.</div>':''}</li>`).join('')}</ul>`;
  const entries=groups.filter(([,rows])=>rows.length).map(([title,rows])=>`<h3>${esc(title)}</h3>${renderRows(rows)}`).join('');
  const optional=snapshots.length?'<details class="collector"><summary>ARP snapshots</summary><div class="collector-body">'+renderRows(snapshots)+'</div></details>':'';
  return entries+optional+(evidence.context_more?'<p class="hint">Additional historical rows remain in the original exports.</p>':'')
    +(evidence.overflow?'<p class="hint">Needs review · this address has more overlapping source records than can be verified together.</p>':'');
}
function historyLink(url,label,unavailable){
  return url?`<a href="${esc(url)}">${esc(label)}</a>`:esc(unavailable);
}
async function loadScopedHistory(offset=0,decision='',refreshed=false){
  const request=++scopedHistoryRequest,ip=$('scopedHistoryAddress').value.trim();
  if(offset&&ip!==historyIP)offset=0;
  if(!offset){
    historyIP=ip;historyRevision='';scopedHistoryDecision=decision;
    $('scopedHistoryRows').replaceChildren();
  }
  const params=new URLSearchParams({ip,decision:scopedHistoryDecision,offset:String(offset)});
  if(historyRevision)params.set('revision',historyRevision);
  $('scopedHistoryMore').hidden=true;
  setStatus('scopedHistoryStatus','Loading saved decisions…');
  try{
    const page=await hostnameReviewRequest('/api/hostnames/scoped-decisions?'+params);
    if(request!==scopedHistoryRequest)return;
    historyRevision=page.revision;
    const statusLabels={needs_review:'Approved earlier · Needs review',approved:'Approved',declined:'Declined',superseded:'Replaced',suspended:'Suspended · review again'};
    $('scopedHistoryRows').insertAdjacentHTML('beforeend',page.items.map(item=>`
      <article class="review-card">
        <h3>${esc(item.hostname)} · ${esc(item.ip)} · ${esc(item.scope_label)}</h3>
        <p>${esc(statusLabels[item.status])} · ${esc(new Date(item.recorded_at).toLocaleString())} · ${esc(item.actor)}</p>
        <p>${esc(item.reason)}</p>
        ${item.suspension_detail?`<p class="hint">${esc(item.suspension_detail)}</p>`:''}
        ${item.network_suspension?`<p class="hint">${esc(item.network_suspension.reason)} An analyst must review the name again.
          ${item.network_suspension.source_url?`<a href="${esc(item.network_suspension.source_url)}">Open conflicting source</a>${item.network_suspension.ordinal?' · row '+esc(item.network_suspension.ordinal):''}`:'The conflicting source is unavailable.'}</p>`:''}
        ${item.source==='manual'?`<p class="hint">Operator entry · scope version ${esc(item.scope_version)}</p>${historyLink(item.anchor.source_url,'Open source for this IP','Original source unavailable')}`:item.answer?
          `<p class="hint">Scope version ${esc(item.scope_version)} · rule .${esc(item.suffix)} version ${esc(item.rule_version)} · captured in ${esc(item.answer.capture_scope.label)}</p>
          ${historyLink(item.review_url,'Open answer review','Answer review unavailable')}
          ${item.vyos_lease?` · ${item.vyos_lease.source_line_url?`<a target="_blank" rel="noopener" href="${esc(item.vyos_lease.source_line_url)}">Original lease line ${esc(item.vyos_lease.ordinal)}</a>`:'Lease line unavailable'}`:''}
          · ${historyLink(item.answer.evidence_url,'Original DNS answer','DNS answer unavailable')}
          ${item.answer.parent?' · '+historyLink(item.answer.parent_session_url,'Parent Sessions record','Parent session unavailable'):''}
          ${renderNetworkHostnameEvidence(item.network_evidence,item.vyos_lease&&!item.vyos_lease.source_line_url?
            '/api/hostnames/evidence/'+encodeURIComponent(item.vyos_lease.evidence_id)+'/file':'')}
          <ul>${item.supporting.map(source=>`<li>${historyLink(source.source.source_url,source.source.label,source.source.label+' · unavailable')}</li>`).join('')}</ul>`:''}
      </article>`).join(''));
    scopedHistoryOffset=page.next_offset;$('scopedHistoryMore').hidden=scopedHistoryOffset===null;
    setStatus('scopedHistoryStatus',page.items.length?(refreshed?'Evidence changed. Back on page one.':''):'No matching decisions.');
    if(refreshed)$('scopedHistoryStatus').scrollIntoView({block:'center'});
  }catch(error){
    if(request!==scopedHistoryRequest)return;
    if(offset&&error.status===409){await loadScopedHistory(0,scopedHistoryDecision,true);return;}
    setStatus('scopedHistoryStatus',error.message,'bad');
  }
}
let scopedReviewRequest=0, scopedInitInProgress=false, shortHostnameSelection=null;
async function loadScopedHostnameReview({focus=false}={}){
  const lease=shortHostnameSelection;
  if(!lease&&(!scopedParams.has('answer')||!scopedParams.has('evidence')))return;
  const request=++scopedReviewRequest;
  scopedReview=null;scopedDecisionAttempt=null;$('scopedHostnameDecision').hidden=true;
  if(focus)$('scopedHostnameReason').value='';
  $('shortHostnameContext').hidden=true;
  $('scopedHostnameContext').replaceChildren();
  setStatus('scopedHostnameStatus','Checking the saved answer and scoped observations…');
  try{
    const data=await hostnameReviewRequest(lease?`/api/hostnames/vyos-leases/${encodeURIComponent(lease.id)}/lines/${lease.ordinal}/dns-match`:
      scopedReviewPath(scopedParams.get('evidence'),scopedParams.get('answer')));
    if(request!==scopedReviewRequest)return;
    if(lease){
      renderShortHostnameMatch(data);
      if(focus)$('shortHostnameContext').focus();
    }
    scopedReview=lease?data.review:data;
    if(scopedReview)renderScopedHostnameReview(scopedReview);
    setStatus('scopedHostnameStatus',scopedReview?.approve_ready?'Ready for review.':'Needs review · check the source and scope support.');
  }catch(error){
    if(request!==scopedReviewRequest)return;
    $('scopedHostnameContext').replaceChildren();setStatus('scopedHostnameStatus',error.message,'bad');
  }
}
async function initScopedHostnames(){
  if(location.hash!=='#scopedHostnameReview'||scopedInitInProgress)return;
  scopedInitInProgress=true;
  try{
    const auth=await hostnameReviewRequest('/api/auth/me');scopedRole=auth.analyst?.role||'';
    vyosCanWrite=!auth.authentication_enabled||scopedRole==='admin';
    const vyosId=new URLSearchParams(location.search).get('vyos');
    $('hostnameVyosImport').hidden=!vyosCanWrite&&!vyosId;
    if(vyosCanWrite){
      const scopes=await hostnameReviewRequest('/api/network-scopes');
      $('hostnameRuleScope').replaceChildren(new Option('Remove suggestion',''),...scopes.map(scope=>new Option(scope.label,scope.scope_id)));
      await loadHostnameScopeRules();$('hostnameScopeRules').hidden=false;
      $('hostnameNetworkImport').hidden=false;
    }
    if(vyosId&&vyosReview?.evidence_id!==vyosId){
      $('hostnameVyosImport').open=true;
      $('hostnameVyosSource').hidden=true;
      try{await renderVyosReview(await hostnameReviewRequest('/api/hostnames/vyos-leases/'+encodeURIComponent(vyosId)));}
      catch(error){setStatus('hostnameVyosStatus',error.message,'bad');}
    }
    if(vyosId&&/^[1-9][0-9]*$/.test(scopedParams.get('lease')||'')){
      shortHostnameSelection={id:vyosId,ordinal:Number(scopedParams.get('lease'))};
    }
    await loadScopedHostnameReview();
    if(scopedParams.has('decision')){
      $('scopedHostnameHistory').open=true;
      await loadScopedHistory(0,scopedParams.get('decision'));
    }
  }catch(error){setStatus('scopedHostnameStatus',error.message,'bad');}
  finally{scopedInitInProgress=false;}
}
$('hostnameScopeRuleForm').onsubmit=async event=>{
  event.preventDefault();const suffix=$('hostnameRuleSuffix').value.trim().replace(/^\./,'').replace(/\.$/,'').toLowerCase(), button=event.submitter;button.disabled=true;
  try{
    await hostnameReviewRequest('/api/hostnames/scope-rules',{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({suffix,scope_id:$('hostnameRuleScope').value||null,expected_revision:editingRule?.suffix===suffix?editingRule.revision:0})});
    editingRule=null;$('hostnameScopeRuleForm').reset();
    await loadHostnameScopeRules();await loadScopedHostnameReview();setStatus('hostnameRuleStatus','Scope rule saved.','good');
  }catch(error){setStatus('hostnameRuleStatus',error.message,'bad');if(error.status===409){editingRule=null;await loadHostnameScopeRules();}}
  finally{button.disabled=false;}
};
$('scopedHostnameReload').onclick=()=>{
  void loadScopedHostnameReview();
  if(scopedHistoryRequest)void loadScopedHistory(0,scopedHistoryDecision);
};
$('scopedHostnameHistory').ontoggle=()=>{
  if($('scopedHostnameHistory').open&&!scopedHistoryRequest&&!scopedParams.has('decision'))void loadScopedHistory();
};
$('scopedHistoryFilter').onsubmit=event=>{event.preventDefault();void loadScopedHistory();};
$('scopedHistoryMore').onclick=()=>{if(scopedHistoryOffset!==null)void loadScopedHistory(scopedHistoryOffset);};
$('scopedHostnameDecision').onsubmit=async event=>{
  event.preventDefault();if(!scopedReview)return;
  const button=event.submitter,action=button.value,reason=$('scopedHostnameReason').value.trim(),replace=$('scopedHostnameReplace').checked;
  const activeReview=scopedReview;
  const request={review_token:activeReview.review_token,action,reason,replace};
  if(activeReview.vyos_lease){
    request.vyos_lease={evidence_id:activeReview.vyos_lease.evidence_id,ordinal:activeReview.vyos_lease.ordinal};
  }
  const identity=JSON.stringify(request);
  if(scopedDecisionAttempt?.identity!==identity){scopedDecisionAttempt={identity,id:scopedRequestId()};}
  const name=scopedReview.answer.hostname,scope=scopedReview.rule.scope_label;
  const actions=[...$('scopedHostnameDecision').querySelectorAll('[type=submit]')];actions.forEach(item=>item.disabled=true);
  try{
    await hostnameReviewRequest(scopedReviewPath(activeReview.answer.evidence_id,activeReview.answer.answer_index),
      {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({...request,request_id:scopedDecisionAttempt.id})});
    inventoryNeedsRefresh=true;
    void initHostnameInventory();
    if(scopedReview!==activeReview)return;
    $('scopedHostnameReason').value='';await loadScopedHostnameReview();
    if($('scopedHostnameHistory').open)void loadScopedHistory();
    setStatus('scopedHostnameStatus',action==='approved'?`${name} approved for ${scope}.`:'Scope suggestion declined.','good');
  }catch(error){if(scopedReview!==activeReview)return;if(error.status===409)await loadScopedHostnameReview();else renderScopedHostnameReview(scopedReview);setStatus('scopedHostnameStatus',error.message,'bad');}
};
$('search').oninput=renderRows;$('refresh').onclick=()=>loadWorkspace('Re-reading retained evidence…');$('bulkApply').onclick=applySource;$('csvTemplate').onclick=csvTemplate;$('txtTemplate').onclick=txtTemplate;$('importForm').onsubmit=importNames;$('evidenceImportForm').onsubmit=importServerEvidence;document.querySelectorAll('[data-copy-target]').forEach(button=>button.onclick=()=>copyCollectionText(button));
let activeHostnameTask;
function activateHostnameTask(){
  const task=location.hash;
  if(task!==activeHostnameTask){
    activeHostnameTask=task;
    if(task==='#arkimeDnsEvidence')void initArkimeDns();
    void initScopedHostnames();
  }
  initHostnamePanel();
}
window.addEventListener('nct:taskchange',activateHostnameTask);
activateHostnameTask();
</script>
</body>
</html>'''
    )
