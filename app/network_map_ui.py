from __future__ import annotations

from fastapi.responses import HTMLResponse

from .passive_communications_ui import COMMUNICATIONS
from .ip_quick_ui import IP_QUICK
from .manual_map_ui import MANUAL_MAP
from .map_lines_ui import LINE_DIALOG, LINE_SCRIPT
from .map_link_review_ui import REVIEW_SCRIPT, REVIEW_STYLE
from .map_interface_scope_ui import SCOPE_SCRIPT
from .map_vlan_ui import VLAN_SCRIPT
from .map_technical_ui import TECHNICAL_DIALOG, TECHNICAL_SCRIPT
from .map_visio_ui import VISIO_SCRIPT
from .map_offline_ui import OFFLINE_SCRIPT
from .map_expansion_ui import EXPANSION_SCRIPT
from .map_presets_ui import PRESET_DIALOG, PRESET_SCRIPT


def network_map_page() -> HTMLResponse:
    return HTMLResponse(
        r'''<!doctype html>
<html class="nct-shell-loading" lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <style id="nct-shell-bootstrap">html.nct-shell-loading body{visibility:hidden}</style>
  <title>NCT · Map</title>
  <style>
    :root { color-scheme:dark; --bg:#08141d; --panel:#0f1d27; --line:#243b47; --text:#e7eef8; --muted:#9eb0b8; --accent:#57d6bf; --device:#5cc8ff; --interface:#ff9f68; --subnet:#c99cff; --host:#61d095; --gateway:#f4c95d; --bad:#ff7b7b; }
    * { box-sizing:border-box; } body { margin:0; background:linear-gradient(135deg,#08141d,#10242e); color:var(--text); font:14px/1.45 system-ui,-apple-system,Segoe UI,sans-serif; }
    header { max-width:1180px; margin:0 auto; padding:26px 0 20px; border-bottom:1px solid var(--line); } h1 { margin:0 0 4px; font-size:27px; } h2 { margin:0 0 11px; font-size:18px; } h3 { margin:18px 0 8px; font-size:14px; } .sub,.meta { color:var(--muted); } .sub { margin:0; } .eyebrow { color:var(--accent); font-weight:700; letter-spacing:.08em; text-transform:uppercase; font-size:11px; }
    .nav { display:flex; flex-wrap:wrap; gap:8px; margin-top:18px; } .nav a { display:inline-flex; align-items:center; border:1px solid #315264; background:#142d38; color:#b9cadc; border-radius:7px; padding:9px 13px; text-decoration:none; font-weight:700; } .nav a:hover { background:#1b4b57; color:#fff; } .nav a.active { background:var(--accent); border-color:var(--accent); color:#07171b; }
    main { max-width:1180px; margin:0 auto; padding:16px 0 60px; } .summary-panel { margin:0 0 12px; padding:8px 10px 10px; border:1px solid var(--line); border-radius:12px; background:rgba(15,29,39,.78); box-shadow:0 8px 24px rgba(0,0,0,.14); } .summary-panel>summary { display:flex; align-items:center; gap:8px; min-height:28px; color:#dceaf1; font-size:12px; font-weight:800; cursor:pointer; list-style:none; } .summary-panel>summary::-webkit-details-marker { display:none; } .summary-panel>summary::before { content:'▸'; color:var(--accent); font-size:14px; } .summary-panel[open]>summary::before { content:'▾'; } .summary-compact { margin-left:auto; color:var(--muted); font-size:11px; font-weight:650; } .summary { display:grid; grid-template-columns:repeat(auto-fit,minmax(120px,1fr)); gap:7px; margin-top:7px; } .stat,.panel { background:rgba(15,29,39,.95); border:1px solid var(--line); border-radius:12px; box-shadow:0 10px 35px rgba(0,0,0,.18); } .stat { display:flex; min-height:42px; align-items:center; gap:8px; padding:7px 11px; border-radius:999px; box-shadow:none; } .stat strong { flex:0 0 auto; font-size:18px; color:#fff; } .stat span { color:var(--muted); font-size:11px; }
    .workspace { display:grid; grid-template-columns:minmax(0,1fr); gap:18px; align-items:start; } .workspace>aside { display:none; } .panel { padding:16px; } .map-toolbar { display:flex; flex-wrap:wrap; gap:9px; align-items:center; margin-bottom:12px; } .map-toolbar input { flex:1 1 240px; } .map-toolbar select { flex:0 1 270px; } input,select { background:#0b1526; color:var(--text); border:1px solid #365071; border-radius:7px; padding:9px 10px; font:inherit; } input:focus,select:focus { outline:2px solid rgba(87,214,191,.3); border-color:var(--accent); } .evidence-files-drawer{margin:0 0 12px;border:1px solid var(--line);border-radius:9px;background:#0a1720}.evidence-files-drawer>summary{position:relative;padding:11px 14px 11px 36px;cursor:pointer;list-style:none;color:#cce7f5;font-weight:800}.evidence-files-drawer>summary::-webkit-details-marker{display:none}.evidence-files-drawer>summary::before{position:absolute;left:15px;top:50%;content:'▶';color:var(--accent);font-size:11px;line-height:1;transform:translateY(-50%);transition:transform .16s ease}.evidence-files-drawer[open]>summary::before{transform:translateY(-50%) rotate(90deg)}.evidence-files-body{padding:0 14px 14px}.evidence-files-body select{width:min(100%,620px)}
    button { border:1px solid #3b6f91; background:#174665; color:#fff; border-radius:7px; padding:9px 12px; font:inherit; font-weight:700; cursor:pointer; } button:hover { background:#1d587d; } button.secondary { background:transparent; border-color:#49617d; } button:disabled { opacity:.55; cursor:not-allowed; }
    #notice { flex:0 0 auto; min-height:22px; margin-bottom:8px; color:var(--muted); } #notice.bad { color:var(--bad); } #notice.good { color:var(--accent); } .legend { display:flex; flex:0 0 auto; flex-wrap:wrap; gap:13px; color:var(--muted); font-size:12px; margin:0 0 10px; } .legend span { display:inline-flex; align-items:center; gap:6px; } .dot { width:10px; height:10px; border-radius:50%; display:inline-block; } .os-box { width:12px; height:10px; border:1px solid; border-radius:2px; display:inline-block; } .line { width:24px; border-top:2px solid #63808d; } .line.dashed { border-top-style:dashed; }
    .map-shell { position:relative; } .canvas { min-height:650px; max-height:900px; overflow:auto; cursor:grab; overscroll-behavior:contain; scrollbar-gutter:stable; background:radial-gradient(circle at center,#10252f 0,#09151d 70%); border:1px solid #203944; border-radius:9px; } .canvas.panning { cursor:grabbing; user-select:none; } .zoom-controls { position:absolute; z-index:8; top:12px; left:12px; display:flex; align-items:center; gap:5px; padding:7px; border:1px solid #365071; border-radius:9px; background:rgba(8,20,29,.94); box-shadow:0 6px 18px rgba(0,0,0,.45); backdrop-filter:blur(8px); } .zoom-controls span.label { padding:0 5px; color:var(--muted); font-size:11px; font-weight:700; text-transform:uppercase; letter-spacing:.05em; } .zoom-controls button { min-width:44px; padding:7px 9px; } svg { display:block; min-width:0; width:100%; touch-action:none; } .map-grid-fill { fill:url(#mapGrid); pointer-events:none; } .map-grid-line { fill:none; stroke:#4d6874; stroke-width:.7; opacity:.28; vector-effect:non-scaling-stroke; } .edge { fill:none; stroke:#58717d; stroke-width:1.7; opacity:.78; pointer-events:none; } .edge.inferred { stroke-dasharray:7 6; opacity:.58; } .edge.transit { stroke:var(--interface); stroke-width:2.8; opacity:.95; } .edge.topology { stroke:var(--device); stroke-width:2.8; opacity:.96; } .edge.selected { stroke:var(--accent); stroke-width:4; opacity:1; filter:drop-shadow(0 0 4px rgba(87,214,191,.8)); } .edge-hit { fill:none; stroke:transparent; stroke-width:16; pointer-events:stroke; cursor:pointer; } .edge-route-handle { fill:var(--accent); stroke:#07171b; stroke-width:3; cursor:move; pointer-events:all; filter:drop-shadow(0 0 4px rgba(87,214,191,.9)); } .edge-label { fill:#ffc08d; font-size:11px; font-weight:700; paint-order:stroke; stroke:#09151d; stroke-width:5px; stroke-linejoin:round; cursor:help; pointer-events:auto; } .edge-label-detail { fill:#e8c39f; font-size:10px; font-weight:600; } .node { cursor:grab; transition:opacity .15s; } .node.dragging { cursor:grabbing; } .node rect { fill:#10232d; stroke-width:2; rx:9; } .node:hover>rect,.node.selected>rect { filter:brightness(1.35); stroke-width:3; } .node.device rect { fill:#102b39; stroke:var(--device); } .node.subnet>rect,.node.subnet_group>rect { fill:#241f38; stroke:var(--subnet); stroke-dasharray:5 3; } .node.subnet.grouped>rect,.node.subnet_group.grouped>rect { fill:#171d31; stroke-dasharray:none; } .node.subnet.needs-scan>rect { stroke:var(--gateway); } .node.subnet.needs-scan .node-subtitle { fill:#f4c95d; } .node.host rect { stroke:var(--host); } .node.gateway rect { stroke:var(--gateway); } .node.device-identity-inferred>rect { stroke-dasharray:7 5; } .device-symbol { color:#d9f3fb; pointer-events:none; } .device-symbol circle,.device-symbol path,.device-symbol polyline,.device-symbol polygon,.device-symbol line,.device-symbol rect { fill:none!important; stroke:currentColor!important; stroke-width:1.8!important; stroke-linecap:round; stroke-linejoin:round; vector-effect:non-scaling-stroke; } .device-symbol .symbol-fill { fill:currentColor!important; stroke:none!important; } .device-symbol.symbol-firewall { color:#ffb083; } .device-symbol.symbol-switch { color:#8be1d0; } .device-symbol.symbol-wireless { color:#d6b9ff; } .device-symbol.symbol-unknown { color:#9eb0b8; } .legend-device-icon { display:inline-flex; align-items:center; justify-content:center; width:20px; height:16px; border:1px solid currentColor; border-radius:4px; font-size:11px; font-weight:900; line-height:1; } .legend-device-icon.router { color:#bdeefa; border-radius:50%; } .legend-device-icon.firewall { color:#ffb083; border-style:double; } .node-title { fill:#f3f8fc; font-size:13px; font-weight:750; pointer-events:none; } .node-subtitle { fill:#90a9b4; font-size:11px; pointer-events:none; } .node-address { fill:#bdeefa; font-size:10.5px; font-family:ui-monospace,SFMono-Regular,Consolas,monospace; pointer-events:none; } .group-divider { stroke:#3d4565; stroke-width:1; } .group-section-title { fill:#d4b7ff; font-size:11px; font-weight:750; pointer-events:none; } .group-host-row { cursor:pointer; } .group-host-row rect { fill:#101a29; stroke:#34475a; stroke-width:1; rx:4; } .group-host-row.os-windows rect { fill:#142b45; stroke:#5cc8ff; } .group-host-row.os-linux rect { fill:#16382e; stroke:#61d095; } .group-host-row.os-macos rect { fill:#30284a; stroke:#c99cff; } .group-host-row.os-network rect { fill:#432d20; stroke:#ff9f68; } .group-host-row.os-other rect { fill:#3c341b; stroke:#f4c95d; } .group-host-row.os-unknown rect { fill:#101a29; stroke:#516678; } .group-host-row:hover rect,.group-host-row.selected rect { fill:#163a40; stroke:var(--accent); stroke-width:1.5; } .group-host-text { fill:#d9e8ef; font-size:10.5px; font-family:ui-monospace,SFMono-Regular,Consolas,monospace; pointer-events:none; } .group-host-row.os-inferred .group-host-text { fill:#ffe3a8; font-weight:800; } .os-inference { color:#ffe3a8; } .os-inference-evidence { display:block; margin-top:3px; color:#d7bd82; font-size:11px; font-weight:500; } .node .endpoint-control-bg { fill:#132938; stroke:#47708a; stroke-width:1; rx:4; } .endpoint-node-control { cursor:pointer; } .endpoint-node-control:hover .endpoint-control-bg { fill:#1b4b57; stroke:var(--accent); } .endpoint-control-text { fill:#dcecf3; font-size:10px; font-weight:750; pointer-events:none; } .node .group-resize-handle { fill:var(--accent); stroke:#08141d; stroke-width:2; rx:2; cursor:nwse-resize; } .node .group-resize-handle:hover { filter:brightness(1.3); } .node.filtered { opacity:.12; } .node.overlay-os-windows>rect { stroke:#5cc8ff; stroke-width:4; } .node.overlay-os-linux>rect { stroke:#61d095; stroke-width:4; } .node.overlay-os-macos>rect { stroke:#c99cff; stroke-width:4; } .node.overlay-os-network>rect { stroke:#ff9f68; stroke-width:4; } .node.overlay-os-other>rect { stroke:#f4c95d; stroke-width:4; } .node.overlay-os-unknown>rect { stroke:#516678; stroke-width:4; } .node.overlay-os-mixed>rect { stroke:#fff; stroke-width:4; stroke-dasharray:8 4; } .node.overlay-exposure-dense>rect { stroke:#ff7b7b; stroke-width:4; } .node.overlay-exposure-moderate>rect { stroke:#f4c95d; stroke-width:4; } .node.overlay-exposure-limited>rect { stroke:#61d095; stroke-width:4; } .node.overlay-gap-conflict>rect { stroke:#ff7b7b; stroke-width:5; } .node.overlay-gap-unknown>rect { stroke:#f4c95d; stroke-width:4; stroke-dasharray:8 4; } .node.overlay-gap-complete>rect { stroke:#61d095; stroke-width:4; } .map-toolbar .layout-name { flex:0 1 160px; } #overlayLegend { max-width:440px; overflow:hidden; text-overflow:ellipsis; }
    .zoom-controls { position:relative; top:auto; left:auto; flex:0 0 auto; width:max-content; margin:0 0 8px 12px; } .zoom-controls .status-pill { margin-left:4px; padding:4px 8px; border:1px solid #365071; border-radius:999px; color:#bfe7f1; background:#102a36; font-size:11px; font-weight:750; white-space:nowrap; } .zoom-controls .selection-status { border-color:var(--accent); color:var(--accent); } .expanded-workspace-controls{display:none}.details-control { position:absolute; z-index:9; top:0; right:12px; display:none; align-items:center; gap:8px; } .details-control label { color:var(--muted); font-size:11px; font-weight:700; } .details-control select { min-width:190px; padding:8px 9px; } #toggleDetails { display:inline-flex; } .minimap { position:absolute; z-index:10; left:16px; bottom:16px; display:none; width:230px; padding:7px; border:1px solid #49617d; border-radius:9px; background:rgba(8,20,29,.94); box-shadow:0 8px 24px rgba(0,0,0,.48); backdrop-filter:blur(8px); } .minimap-title { display:flex; justify-content:space-between; margin:0 2px 5px; color:var(--muted); font-size:10px; font-weight:750; text-transform:uppercase; letter-spacing:.05em; } #miniMap { width:214px; height:134px; border:1px solid #294753; border-radius:5px; background:#0a1820; cursor:crosshair; touch-action:none; } .mini-edge { stroke:#49616e; stroke-width:5; opacity:.7; } .mini-node { stroke-width:7; } .mini-node.selected { stroke:#fff; stroke-width:11; } .mini-viewport { fill:rgba(87,214,191,.1); stroke:var(--accent); stroke-width:7; vector-effect:non-scaling-stroke; } body.map-expanded { overflow:hidden; } .workspace.map-expanded { position:fixed; inset:10px; z-index:300; display:block; padding:0; background:#08141d; } .workspace.map-expanded>.map-panel { display:flex; flex-direction:column; min-width:0; height:calc(100vh - 20px); overflow:hidden; } .workspace.map-expanded .map-shell { display:flex; flex:1 1 auto; flex-direction:column; min-height:0; } .workspace.map-expanded .expanded-workspace-controls{position:absolute;z-index:42;top:12px;right:12px;left:12px;display:flex;align-items:center;pointer-events:none}.workspace.map-expanded .expanded-workspace-controls button{pointer-events:auto}.workspace.map-expanded #zoomFit{border-color:var(--accent);background:var(--accent);color:#06191e;font-weight:900;box-shadow:0 0 0 2px rgba(87,214,191,.22),0 7px 18px rgba(0,0,0,.45)}.workspace.map-expanded #toggleMapControls{margin-left:auto;margin-right:8px;background:rgba(8,20,29,.96);box-shadow:0 7px 18px rgba(0,0,0,.45)}.workspace.map-expanded #toggleWorkspace{display:inline-flex;align-items:center;justify-content:center;width:40px;min-width:40px;height:38px;padding:0;border-color:#7b929c;background:rgba(8,20,29,.96);color:#eef8fb;font-size:24px;font-weight:900;line-height:1;box-shadow:0 7px 18px rgba(0,0,0,.45)} .workspace.map-expanded .canvas { flex:1 1 auto; height:auto; min-height:0; max-height:none; } .workspace.map-expanded .details-control,.workspace.map-expanded .minimap { display:flex; } .workspace.map-expanded .minimap { flex-direction:column; } .workspace.map-expanded .map-shell>#details { display:block; position:absolute; z-index:12; top:calc(var(--canvas-top, 48px) + 1px); right:1px; bottom:1px; width:clamp(260px,30%,340px); height:auto; max-height:none; overflow:auto; border-radius:8px; background:rgba(15,29,39,.97); box-shadow:-10px 0 24px rgba(0,0,0,.42); backdrop-filter:blur(10px); } .workspace.map-expanded.details-collapsed .map-shell>#details { display:none; } .endpoint-controls { display:grid; grid-template-columns:1fr 1fr; gap:9px; margin-top:12px; } .endpoint-controls label { color:var(--muted); font-size:11px; font-weight:700; } .endpoint-controls select,.endpoint-controls button { width:100%; margin-top:4px; }
    #map:not(.lod-summary) .group-host-hint, #map.lod-summary .group-host-summary { display:none; }
    .node-zoom-detail { fill:#bdeefa; font-size:10px; font-weight:700; paint-order:stroke; stroke:#09151d; stroke-width:4px; pointer-events:none; } .external-wan-ring { fill:#332d17; stroke:#ffd86b; stroke-width:5; filter:drop-shadow(0 0 9px rgba(244,201,93,.75)); } .external-wan-device-core { fill:#123a52; stroke:#76d7ff; stroke-width:3; } .external-wan-orb:hover .external-wan-device-core,.external-wan-orb.selected .external-wan-device-core { filter:brightness(1.28); stroke:#fff; } .external-wan-orb.selected .external-wan-ring { stroke:#fff2a8; stroke-width:7; } .external-wan-text-path { fill:none; stroke:none; } .external-wan-label { fill:#ffd86b; font-size:12px; font-weight:900; letter-spacing:.12em; pointer-events:none; } .external-wan-detail { fill:#f5e5ad; font-size:9px; font-weight:750; letter-spacing:.025em; pointer-events:none; } .external-device-title { fill:#fff; font-size:16px; font-weight:850; pointer-events:none; } .external-device-subtitle { fill:#bdeefa; font-size:11px; font-weight:750; pointer-events:none; } .external-device-meta { fill:#d7eaf3; font-size:9.5px; font-family:ui-monospace,SFMono-Regular,Consolas,monospace; pointer-events:none; } #map.lod-overview .node-subtitle,#map.lod-overview .node-address,#map.lod-overview .edge-label,#map.lod-overview .endpoint-node-control,#map.lod-overview .group-host-row,#map.lod-overview .group-section-title,#map.lod-overview .group-divider,#map.lod-overview .group-resize-handle,#map.lod-overview .node-zoom-detail,#map.lod-overview .external-wan-detail,#map.lod-overview .external-device-meta { display:none; } #map.lod-overview .node-title { font-size:16px; } #map.lod-summary .node-address,#map.lod-summary .endpoint-node-control,#map.lod-summary .group-host-row,#map.lod-summary .group-section-title,#map.lod-summary .group-divider,#map.lod-summary .group-resize-handle,#map.lod-summary .node-zoom-detail,#map.lod-summary .edge-label-detail { display:none; } #map.lod-full .node-zoom-detail { display:none; }
    .reach-focus-panel { display:grid; grid-template-columns:minmax(0,1fr) auto; gap:8px 18px; align-items:start; margin:0 0 12px; padding:12px 14px; border:1px solid var(--accent); border-radius:10px; background:rgba(9,35,43,.96); box-shadow:0 8px 24px rgba(0,0,0,.25); } .reach-focus-panel[hidden] { display:none; } .reach-focus-panel h2 { margin:0; color:var(--accent); font-size:15px; } .reach-focus-panel p { margin:3px 0 0; color:#d6e7ed; } .reach-focus-panel details { grid-column:1/-1; border-top:1px solid #315264; padding-top:8px; } .reach-focus-panel summary { cursor:pointer; color:#bdeefa; font-weight:750; } .reach-focus-evidence { display:grid; grid-template-columns:repeat(auto-fit,minmax(220px,1fr)); gap:7px; margin-top:8px; } .reach-focus-evidence div { padding:8px; border:1px solid #315264; border-radius:7px; background:#091820; } .reach-focus-evidence strong { display:block; } .node.reach-focus-dim,.edge.reach-focus-dim,.edge-hit.reach-focus-dim,.edge-label.reach-focus-dim,.wan-uplink.reach-focus-dim { opacity:.1!important; } .node.reach-focus-match>rect { stroke:var(--accent)!important; stroke-width:5!important; filter:drop-shadow(0 0 9px rgba(87,214,191,.9)); } .edge.reach-focus-match,.wan-uplink.reach-focus-match { stroke:var(--accent)!important; stroke-width:4!important; opacity:1!important; filter:drop-shadow(0 0 5px rgba(87,214,191,.8)); } .edge-label.reach-focus-match { fill:#fff; } .group-host-row.reach-focus-host rect { stroke:#fff!important; stroke-width:3!important; filter:drop-shadow(0 0 5px rgba(87,214,191,.9)); } .mini-node.reach-focus-match { stroke:#fff; stroke-width:12; }
    .selection-tools,.edge-tools,.annotation-tools { position:relative; z-index:11; display:flex; flex-wrap:wrap; width:max-content; max-width:calc(100% - 24px); gap:5px; margin:0 0 8px 12px; padding:6px; border:1px solid #365071; border-radius:8px; background:rgba(8,20,29,.95); box-shadow:0 6px 18px rgba(0,0,0,.42); } .selection-tools[hidden],.edge-tools[hidden],.annotation-tools[hidden] { display:none; } .selection-tools button,.edge-tools button,.annotation-tools button { padding:6px 8px; font-size:11px; } .edge-tools,.annotation-tools { align-items:center; border-color:#3d8b83; } .edge-tools label,.annotation-tools label { color:var(--muted); font-size:11px; font-weight:700; } .edge-tools select { min-width:195px; padding:6px 8px; font-size:11px; } .edge-selection-label { max-width:260px; overflow:hidden; color:var(--accent); font-size:11px; font-weight:800; text-overflow:ellipsis; white-space:nowrap; } .markup-actions { display:inline-flex; align-items:center; gap:5px; padding:4px 6px; border:1px solid #365071; border-radius:7px; } .markup-actions label { color:var(--muted); font-size:11px; font-weight:700; } .markup-actions input[type=color],.annotation-tools input[type=color] { width:34px; height:30px; padding:2px; border:1px solid #49617d; border-radius:5px; background:#0b1526; cursor:pointer; } .markup-actions button { padding:7px 8px; font-size:11px; } .annotation-tools input[type=text] { min-width:210px; padding:6px 8px; font-size:11px; } .annotation-tools select { padding:6px 8px; font-size:11px; } .map-annotation { cursor:move; } .map-annotation .annotation-shape { stroke-width:2; vector-effect:non-scaling-stroke; } .map-annotation.region .annotation-shape { fill-opacity:.11; stroke-dasharray:8 5; } .map-annotation.label .annotation-shape { fill:#0b1b24; fill-opacity:.94; } .map-annotation.selected .annotation-shape { stroke-width:4; filter:drop-shadow(0 0 5px rgba(255,255,255,.5)); } .annotation-text { fill:#f4f8fb; font-size:13px; font-weight:800; paint-order:stroke; stroke:#08141d; stroke-width:4px; stroke-linejoin:round; pointer-events:none; } .annotation-resize { fill:#fff; stroke:#08141d; stroke-width:2; cursor:nwse-resize; } .gateway-compound-hull { fill:rgba(244,201,93,.055); stroke:#8c7b43; stroke-width:1.5; stroke-dasharray:4 5; pointer-events:none; vector-effect:non-scaling-stroke; } .gateway-compound-bridge { fill:none; stroke:#f4c95d; stroke-width:4; pointer-events:none; vector-effect:non-scaling-stroke; } .node.search-match>rect { stroke:#fff; stroke-width:4; filter:drop-shadow(0 0 6px var(--accent)); } .node.isolated-out,.edge.isolated-out,.edge-hit.isolated-out,.edge-label.isolated-out,.edge-route-handle.isolated-out,.wan-uplink.isolated-out { display:none; } .node.locked { cursor:not-allowed; } .node-lock { fill:#f4c95d; font-size:13px; pointer-events:none; } .node.wan-anchor>rect { stroke:#f4c95d; stroke-width:4; filter:drop-shadow(0 0 7px rgba(244,201,93,.75)); } .node.external-wan>rect { fill:#332d17; stroke:#ffd86b; stroke-width:4; filter:drop-shadow(0 0 8px rgba(244,201,93,.82)); } .wan-boundary-marker { position:relative; z-index:9; display:flex; align-items:center; justify-content:center; gap:8px; width:max-content; max-width:calc(100% - 48px); margin:0 auto -1px; padding:5px 14px 6px; border:2px solid #f4c95d; border-bottom:0; border-radius:9px 9px 0 0; background:#2b2818; color:#f4c95d; box-shadow:0 -5px 16px rgba(244,201,93,.16); } .wan-boundary-marker[hidden] { display:none; } .wan-boundary-marker strong { font-size:13px; letter-spacing:.14em; } .wan-boundary-marker span { max-width:min(52vw,560px); overflow:hidden; color:#eadb9d; font-size:10px; font-weight:700; text-overflow:ellipsis; white-space:nowrap; } .wan-uplink { fill:none; stroke:#f4c95d; stroke-width:3.5; stroke-linecap:round; filter:drop-shadow(0 0 5px rgba(244,201,93,.72)); pointer-events:none; vector-effect:non-scaling-stroke; } .wan-uplink-terminal { fill:#f4c95d; stroke:#09151d; stroke-width:2; pointer-events:none; vector-effect:non-scaling-stroke; } .lasso-box { fill:rgba(87,214,191,.12); stroke:var(--accent); stroke-width:2; stroke-dasharray:7 5; pointer-events:none; } .canvas.lasso { cursor:crosshair; } .search-nav { display:inline-flex; align-items:center; gap:4px; } .search-nav button { padding:7px 9px; } .search-nav .meta { min-width:64px; text-align:center; font-size:11px; } .context-menu { position:fixed; z-index:500; min-width:210px; padding:6px; border:1px solid #49617d; border-radius:8px; background:#0b1b24; box-shadow:0 12px 34px rgba(0,0,0,.55); } .context-menu[hidden],.context-menu button[hidden] { display:none; } .context-menu button { display:block; width:100%; padding:8px 9px; border:0; text-align:left; background:transparent; } .context-menu button:hover { background:#1b4b57; } .details-control #minimapSize { min-width:90px; } .minimap.user-hidden { display:none!important; } .minimap.small { width:180px; } .minimap.small #miniMap { width:164px; height:102px; } .minimap.large { width:310px; } .minimap.large #miniMap { width:294px; height:184px; }
    .hidden-objects { margin:0 0 10px; border:1px solid #4c445f; border-radius:8px; background:#101825; } .hidden-objects[hidden] { display:none; } .hidden-objects>summary { display:flex; align-items:center; gap:8px; padding:8px 11px; color:#d7c9ed; font-size:12px; font-weight:800; cursor:pointer; list-style:none; } .hidden-objects>summary::-webkit-details-marker { display:none; } .hidden-objects>summary::before { content:'▸'; color:var(--subnet); } .hidden-objects[open]>summary::before { content:'▾'; } .hidden-object-count { margin-left:auto; color:var(--muted); font-weight:650; } .hidden-object-list { display:grid; gap:6px; padding:0 10px 10px; } .hidden-object-row { display:flex; align-items:center; gap:9px; padding:7px 8px; border:1px solid #2f4052; border-radius:6px; background:#0b1521; } .hidden-object-row span { min-width:0; flex:1; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; } .hidden-object-row button,.hidden-objects .restore-all { padding:5px 8px; font-size:11px; } .hidden-objects .restore-all { margin:0 10px 10px; }
    .parking-lot { margin:0 0 10px; padding:9px 11px; border:1px solid #3d8b83; border-radius:9px; background:#0d2027; } .parking-lot>summary { cursor:pointer; color:var(--accent); font-weight:850; } .parking-summary { margin-left:7px; color:var(--muted); font-size:11px; font-weight:650; } .parking-actions { display:flex; flex-wrap:wrap; gap:7px; align-items:center; margin:10px 0; } .parking-actions button { padding:6px 9px; font-size:11px; } .parking-groups { display:grid; grid-template-columns:repeat(auto-fit,minmax(230px,1fr)); gap:9px; } .parking-group { min-width:0; padding:8px; border:1px solid #294753; border-radius:7px; background:#0a1820; } .parking-group h3 { margin:0 0 6px; color:#c6d9e0; font-size:11px; text-transform:uppercase; letter-spacing:.06em; } .parking-stack { display:grid; gap:5px; max-height:180px; overflow:auto; } .parking-card { display:grid; grid-template-columns:minmax(0,1fr) auto; gap:2px 8px; align-items:center; padding:6px 7px; border:1px solid #365071; border-radius:6px; background:#111f2c; } .parking-card strong { overflow:hidden; color:#eef6f9; font-size:11px; text-overflow:ellipsis; white-space:nowrap; } .parking-card small { overflow:hidden; color:var(--muted); font-size:10px; text-overflow:ellipsis; white-space:nowrap; } .parking-card button { grid-column:2; grid-row:1/3; padding:5px 8px; font-size:10px; } .parking-empty { padding:8px; color:var(--muted); font-size:11px; } .edit-only { display:none!important; } body.map-editing .edit-only { display:inline-flex!important; } .node-parking-status { fill:#f4c95d; font-size:10px; font-weight:800; paint-order:stroke; stroke:#09151d; stroke-width:4px; pointer-events:none; } body:not(.map-editing) .parking-lot,body:not(.map-editing) .map-edit-only,body:not(.map-editing) .selection-tools,body:not(.map-editing) .edge-tools,body:not(.map-editing) .annotation-tools,body:not(.map-editing) #details .endpoint-controls:has(#hideObjectControl) { display:none!important; } body:not(.map-editing) .node { cursor:pointer; } .edge.inspected,.edge-hit:focus-visible { stroke:var(--accent); stroke-width:4; opacity:1; }
    .edge-hit:focus { outline:none; }
    .edge.interface-preview { stroke:var(--accent); stroke-width:6; opacity:1; filter:drop-shadow(0 0 4px var(--accent)); }
    .connection-ends { display:grid; gap:8px; }
    .connection-ends section,.connection-path { border:1px solid var(--line); border-radius:8px; padding:9px; }
    .connection-ends h3 { margin:0 0 6px; }
    .connection-fields { display:grid; grid-template-columns:minmax(5.5rem,auto) minmax(0,1fr); gap:5px 9px; margin:6px 0; overflow-wrap:anywhere; }
    .connection-fields dt { color:var(--muted); }
    .connection-fields dd { margin:0; }
    .connection-path { margin-top:9px; }
    .connection-path summary { cursor:pointer; font-weight:700; }
    .connection-trace { margin-bottom:8px; }
    .map-interface-row { width:100%; text-align:left; white-space:normal; } body:not(.map-editing) .map-annotation { cursor:default; } body.map-editing .map-panel { box-shadow:0 0 0 2px rgba(87,214,191,.28),0 10px 35px rgba(0,0,0,.18); } .workspace.map-expanded .parking-lot { flex:0 0 auto; max-height:230px; overflow:auto; }
    .details-empty { color:var(--muted); padding:12px 0; } .identity { padding-bottom:12px; border-bottom:1px solid var(--line); } .identity code { color:#bdeefa; } .badge { display:inline-block; margin:2px 5px 2px 0; padding:3px 7px; border-radius:999px; background:#173743; color:#bfe7f1; font-size:11px; } .kv { display:grid; grid-template-columns:90px 1fr; gap:6px 9px; font-size:12px; margin-top:12px; } .kv span:nth-child(odd) { color:var(--muted); } .list { margin:7px 0 0; padding-left:18px; color:#cce2eb; font-size:12px; } .source { display:block; border:1px solid #294753; border-radius:7px; padding:8px; margin-top:7px; color:#bfe8f4; text-decoration:none; overflow-wrap:anywhere; } .source:hover { text-decoration:underline; } table { width:100%; border-collapse:collapse; font-size:11px; } th,td { padding:6px 4px; border-bottom:1px solid #263f49; text-align:left; vertical-align:top; } th { color:var(--muted); } .file-browser { margin:4px 0 12px; padding:10px 12px; border:1px solid #294753; border-radius:8px; background:#0b1b24; color:#cce2eb; font-size:12px; } .file-browser h3 { margin:0 0 5px; } .file-browser ul { margin:6px 0 0; padding-left:17px; } .file-browser li { margin:4px 0; } .file-browser a { color:#8be1d0; } .file-browser .meta { color:var(--muted); }
    .warnings { margin-top:15px; } .warning { background:#342d17; border:1px solid #6d5b25; border-radius:8px; padding:9px 11px; color:#f2d78a; margin-top:7px; } .sr-only { position:absolute; width:1px; height:1px; padding:0; margin:-1px; overflow:hidden; clip:rect(0,0,0,0); white-space:nowrap; border:0; }
    @media (max-width:1200px) { header,main { padding-left:4vw; padding-right:4vw; } } @media (max-width:900px) { .workspace { grid-template-columns:1fr; } .workspace>aside { position:static; max-height:none; } .summary { grid-template-columns:repeat(2,1fr); } }
    header { position:sticky; top:0; z-index:100; padding-top:16px; padding-bottom:14px; background:rgba(8,20,29,.96); backdrop-filter:blur(14px); box-shadow:0 9px 24px rgba(0,0,0,.38); } header h1 { font-size:25px; } .nav { margin-top:12px; } #overlayLegend { max-width:260px; }
    .canvas { display:flex; align-items:flex-start; justify-content:flex-start; }
    .canvas.map-centered-x { justify-content:center; }
    .canvas.map-centered-y { align-items:center; }
    #map { flex:0 0 auto; margin:var(--fit-gutter,0); }
    #mapCanvas.fit-content { justify-content:flex-start; align-items:flex-start; }
    .workspace.map-expanded:not(.details-empty):not(.details-collapsed) .map-shell > #mapLegendOverlay {
      --details-width:clamp(260px,30%,340px);
      right:calc(var(--details-width) + 16px);
      width:min(560px,calc(100% - var(--details-width) - 32px));
    }
  </style>
  <style>.nct-brand{display:flex;width:max-content;flex-direction:column;align-items:center;margin:0 auto;color:var(--text);line-height:1;text-align:center}.nct-brand>strong{padding-left:.24em;font-size:40px;letter-spacing:.24em}.nct-brand span{margin-top:3px;padding-top:3px;border-top:1px solid var(--accent);color:var(--muted);font-size:9px;font-weight:650;letter-spacing:.09em;text-transform:uppercase;white-space:nowrap}.nct-brand span b{color:var(--accent);font-size:1.16em;font-weight:950}.nav{justify-content:center;margin-top:8px!important}.nav a{padding-top:6px!important;padding-bottom:6px!important}</style>
  <style>.device-symbol.symbol-router{color:#bdeefa}.wan-uplink-terminal.isolated-out{display:none}.node .endpoint-control-bg{rx:5}.wan-boundary-rail{position:relative;flex:0 0 32px;width:100%;height:32px;overflow:visible}.wan-boundary-rail[hidden]{display:none}.wan-boundary-rail .wan-boundary-marker{position:absolute;bottom:-1px;left:50%;margin:0;transform:translateX(-50%);will-change:left}.details-control{display:none}.workspace.map-expanded .details-control{display:flex}.details-control>label,.details-control>#workspaceSize,.details-control>#minimapSize,.details-control>#toggleMinimap{display:none}.workspace.map-expanded .details-control>label,.workspace.map-expanded .details-control>#workspaceSize,.workspace.map-expanded .details-control>#minimapSize,.workspace.map-expanded .details-control>#toggleMinimap{display:inline-flex}.workspace.details-empty,.workspace.details-collapsed{grid-template-columns:minmax(0,1fr)}.workspace.details-empty>#details,.workspace.details-collapsed>#details,.workspace.map-expanded.details-empty .map-shell>#details,.workspace.map-expanded.details-collapsed .map-shell>#details{display:none}.map-inventory-bar{position:relative;margin:0 0 12px;padding:8px 10px;border:1px solid var(--line);border-radius:10px;background:rgba(15,29,39,.98);box-shadow:0 8px 24px rgba(0,0,0,.3)}.map-inventory-bar .summary{margin:0}.map-layout-panel{margin:0 0 12px;padding:14px 16px}.map-layout-heading{display:flex;align-items:flex-start;justify-content:space-between;gap:16px;margin-bottom:12px}.map-layout-heading h2{margin:1px 0 3px}.map-layout-heading p{max-width:760px;margin:0}.map-layout-actions{display:flex;flex:none;gap:8px}.map-layout-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:8px;padding-top:12px;border-top:1px solid var(--line)}.map-layout-grid>*{min-width:0;width:100%}.map-layout-grid input,.map-layout-grid select,.map-layout-grid button{font-size:12px;padding:8px 9px}.map-layout-grid .markup-actions{grid-column:1/-1;width:100%;justify-content:flex-start}.map-task-panel{margin:0;padding:18px}.map-task-panel>.map-task-intro{max-width:840px;margin:0 0 16px}.map-task-panel>.map-task-intro h2{margin:0 0 5px}.map-task-panel>.map-task-intro p{margin:0}@media(max-width:760px){.map-layout-heading{display:grid}.map-layout-actions{width:100%}.map-layout-actions button{width:100%}}</style>
  <style>.edge-endpoint-label{fill:#d7f5ff;font:850 10.5px ui-monospace,SFMono-Regular,Consolas,monospace;paint-order:stroke;stroke:#07131b;stroke-width:6px;stroke-opacity:.96;stroke-linejoin:round;filter:drop-shadow(0 1px 2px rgba(0,0,0,.9));pointer-events:none}.map-annotation.region.grouped .annotation-shape{fill-opacity:0}.composite-annotation-fill{pointer-events:none}#map.lod-overview .edge-endpoint-label,.edge-endpoint-label.isolated-out{display:none}.edge-endpoint-label.reach-focus-dim{opacity:.1!important}.edge-endpoint-label.reach-focus-match{fill:var(--reach-focus-color,#fff)!important}.node.reach-focus-match>rect{stroke:var(--reach-focus-color,var(--accent))!important}.edge.reach-focus-match,.wan-uplink.reach-focus-match{stroke:var(--reach-focus-color,var(--accent))!important}.mini-node.reach-focus-match{stroke:var(--reach-focus-color,#fff)!important}.node.reach-focus-shared>rect,.mini-node.reach-focus-shared{stroke:var(--text)!important;stroke-dasharray:8 5!important}.edge.reach-focus-shared,.wan-uplink.reach-focus-shared{stroke:var(--text)!important;stroke-dasharray:11 7!important}.edge-label.reach-focus-shared,.edge-endpoint-label.reach-focus-shared{fill:var(--text)!important}.reach-path-key{grid-column:1/-1;display:flex;flex-wrap:wrap;gap:7px;padding-top:8px;border-top:1px solid #315264}.reach-path-toggle{--path-color:#9eb0b8;display:flex;align-items:center;gap:7px;margin:0;padding:6px 9px;border:1px solid color-mix(in srgb,var(--path-color) 60%,#315264);border-radius:8px;background:#091820;color:#d6e7ed;cursor:pointer}.reach-path-toggle input{width:auto;accent-color:var(--path-color)}.reach-path-toggle i{width:18px;height:5px;border-radius:99px;background:var(--path-color)}.reach-path-toggle small{color:#9eb0b8}.reach-path-toggle.role-active{--path-color:#57d6bf}.reach-path-toggle.role-active_failover{--path-color:#35d0f2}.reach-path-toggle.role-equal_cost{--path-color:#73bfff}.reach-path-toggle.role-standby{--path-color:#f4c95d}.reach-path-toggle.role-fallback{--path-color:#c49aff}.reach-path-toggle.role-possible_alternate{--path-color:#ff9f68}.reach-path-toggle.role-blocked{--path-color:#ff7b7b}.reach-path-toggle.role-unavailable{--path-color:#788b96}.reach-path-shared-key{display:flex;align-items:center;gap:7px;padding:6px 9px;border:1px dashed var(--text);border-radius:8px;color:var(--text)}.reach-path-shared-key i{width:18px;height:5px;background:repeating-linear-gradient(90deg,var(--text) 0 5px,transparent 5px 8px)}</style>
  <style>.service-exposure-groups{display:grid;gap:10px}.service-exposure-group{min-width:0;padding:10px;border:1px solid var(--line);border-radius:8px;background:color-mix(in srgb,var(--panel) 72%,var(--bg))}.service-exposure-group h4{margin:0 0 7px;color:var(--text)}.service-exposure-group.unmatched{border-style:dashed}.service-exposure-table{min-width:0;width:100%;table-layout:fixed}.service-exposure-table th:first-child{width:21%}.service-exposure-table th:nth-child(2){width:38%}.service-exposure-table th:nth-child(3){width:41%}.service-exposure-table td{overflow-wrap:anywhere}.service-exposure-table a{color:var(--blue)}
  .service-exposure-group{container-type:inline-size}
  .service-exposure-table .service-sources{padding:0;border:0;background:transparent;margin:0;min-width:0}
  .service-sources summary{cursor:pointer;font-weight:600;padding:5px 0;white-space:normal;overflow-wrap:anywhere}
  .service-sources ul{list-style:none;padding:0;margin:0 0 6px}
  .service-sources li{padding:6px 0;border-top:1px solid var(--line);white-space:normal;overflow-wrap:anywhere}
  @container(max-width:620px){
    .service-exposure-table,.service-exposure-table tbody{display:block}
    .service-exposure-table thead{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}
    .service-exposure-table tr{display:grid;grid-template-columns:auto minmax(0,1fr);align-items:start;padding:8px 0;border-top:1px solid var(--line)}
    .service-exposure-table tr td{display:block;min-width:0;max-width:100%;width:auto;white-space:normal;padding:3px 4px;border:none}
    .service-exposure-table tr td:first-child{max-width:9em}
    .service-exposure-table tr td:last-child{grid-column:1/-1}
  }</style>
  <style>.summary-panel>summary::before,.hidden-objects>summary::before{content:'▶';line-height:1;transition:transform .16s ease}.summary-panel[open]>summary::before,.hidden-objects[open]>summary::before{content:'▶';transform:rotate(90deg)}.parking-lot>summary,.reach-focus-panel details>summary{position:relative;padding-left:22px;list-style:none}.parking-lot>summary::-webkit-details-marker,.reach-focus-panel details>summary::-webkit-details-marker{display:none}.parking-lot>summary::before,.reach-focus-panel details>summary::before{position:absolute;left:1px;top:50%;content:'▶';color:var(--accent);font-size:11px;line-height:1;transform:translateY(-50%);transition:transform .16s ease}.parking-lot[open]>summary::before,.reach-focus-panel details[open]>summary::before{transform:translateY(-50%) rotate(90deg)}</style>
  <style>
    body.nct-tutorial-active #mapControlSidebar:has(#mapScopeFilter.nct-tutorial-target){
      position:fixed!important;top:84px!important;right:20px!important;left:auto!important;bottom:auto!important;
      max-height:calc(50dvh - 94px)!important;z-index:605
    }
    .map-control-sidebar{position:absolute;z-index:24;top:54px;right:12px;width:min(360px,calc(100% - 24px));max-height:calc(100% - 70px);overflow:auto;padding:10px;border:1px solid #49617d;border-radius:10px;background:rgba(8,20,29,.97);box-shadow:0 12px 34px rgba(0,0,0,.56);backdrop-filter:blur(10px)}.map-control-sidebar[hidden],.map-legend-overlay[hidden]{display:none}.map-control-header{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:8px}.map-control-header strong{color:var(--accent);font-size:14px}.map-control-header button{padding:5px 8px}.map-control-group{margin-top:8px;border:1px solid #294753;border-radius:8px;background:#0a1820}.map-control-group>summary{padding:9px 10px;color:#d9eaf1;font-size:12px;font-weight:850;cursor:pointer}.map-control-grid{display:grid;grid-template-columns:1fr 1fr;gap:7px;padding:0 9px 9px}.map-control-grid>*{min-width:0;width:100%}.map-control-grid input,.map-control-grid select,.map-control-grid button{font-size:11px;padding:7px 8px}.map-control-grid .markup-actions{grid-column:1/-1;width:100%;justify-content:center}.map-control-sidebar .hidden-objects,.map-control-sidebar .parking-lot{margin:8px 0 0}.map-control-sidebar .parking-lot{max-height:none!important;overflow:visible!important}.map-legend-overlay{position:absolute;z-index:14;right:16px;bottom:16px;width:min(560px,calc(100% - 32px));max-height:44%;overflow:auto;padding:9px 11px;border:1px solid #49617d;border-radius:9px;background:rgba(8,20,29,.94);box-shadow:0 8px 24px rgba(0,0,0,.48);backdrop-filter:blur(8px)}.map-legend-overlay .legend{margin:0}.vendor-key{display:inline-flex;align-items:center;gap:5px}.vendor-swatch{width:11px;height:11px;border:2px solid;border-radius:3px}.vendor-cisco{background:#143b57;border-color:#5cc8ff}.vendor-juniper{background:#32274d;border-color:#c99cff}.vendor-fortinet{background:#4b2224;border-color:#ff7b7b}.vendor-paloalto{background:#4b2d1c;border-color:#ff9f68}.vendor-vmware{background:#133c3b;border-color:#57d6bf}.vendor-vyos{background:#183b2d;border-color:#61d095}.vendor-pfsense{background:#42351b;border-color:#f4c95d}.node.vendor-cisco>rect{fill:#143b57;stroke:#5cc8ff}.node.vendor-juniper>rect{fill:#32274d;stroke:#c99cff}.node.vendor-fortinet>rect{fill:#4b2224;stroke:#ff7b7b}.node.vendor-paloalto>rect{fill:#4b2d1c;stroke:#ff9f68}.node.vendor-vmware>rect{fill:#133c3b;stroke:#57d6bf}.node.vendor-vyos>rect{fill:#183b2d;stroke:#61d095}.node.vendor-pfsense>rect{fill:#42351b;stroke:#f4c95d}.node.vendor-other>rect{fill:#1b2932;stroke:#90a9b4}.zoom-controls #gridSnap{width:126px;min-width:126px;padding:7px 8px;font-size:11px}#notice[hidden]{display:none}.workspace.map-expanded .map-control-sidebar{position:fixed;top:62px;right:24px;max-height:calc(100vh - 86px)}
    .zoom-controls{width:auto;max-width:calc(100% - 24px);flex-wrap:wrap}.details-control{display:none!important}.zoom-controls #minimapSize{min-width:92px;width:92px;padding:7px 8px;font-size:11px}.map-control-sidebar .selection-tools,.map-control-sidebar .edge-tools,.map-control-sidebar .annotation-tools{width:100%;max-width:none;margin:8px 0 0;box-shadow:none}.map-control-sidebar .annotation-tools input[type=text]{min-width:0;flex:1 1 150px}.map-annotation.region .annotation-text{display:none}.map-annotation.grouped .annotation-shape{stroke:none}.map-annotation.grouped.selected .annotation-shape{filter:none}.composite-annotation-outline{pointer-events:none}.annotation-tools input[type=number]{width:76px;padding:6px 8px;font-size:11px}.annotation-rotate-line{stroke:#fff;stroke-width:2;stroke-dasharray:4 3;pointer-events:none;vector-effect:non-scaling-stroke}.annotation-rotate{fill:var(--accent);stroke:#08141d;stroke-width:3;cursor:grab;vector-effect:non-scaling-stroke}.annotation-rotate:active{cursor:grabbing}.workspace-toggle-dock{gap:8px}.details-control>label[for="workspaceSize"],#workspaceSize{display:none!important}.map-control-header{cursor:move;touch-action:none;user-select:none}.map-control-header strong{cursor:move}.map-control-header button{cursor:pointer}.map-control-sidebar{max-height:var(--map-control-max-height,calc(100% - 70px))}.map-control-sidebar.dragging{opacity:.96;transition:none}.map-control-sidebar[data-corner="top-left"]{top:var(--map-control-top,54px);right:auto;bottom:auto;left:var(--map-control-left,12px)}.map-control-sidebar[data-corner="top-right"]{top:var(--map-control-top,54px);right:var(--map-control-right,12px);bottom:auto;left:auto}.map-control-sidebar[data-corner="bottom-left"]{top:auto;right:auto;bottom:var(--map-control-bottom,12px);left:var(--map-control-left,12px)}.map-control-sidebar[data-corner="bottom-right"]{top:auto;right:var(--map-control-right,12px);bottom:var(--map-control-bottom,12px);left:auto}.workspace.map-expanded .map-control-sidebar{position:absolute;max-height:var(--map-control-max-height,calc(100% - 70px))}.workspace.map-expanded .map-control-sidebar[data-corner="top-left"]{top:var(--map-control-top,54px);right:auto;bottom:auto;left:var(--map-control-left,12px)}.workspace.map-expanded .map-control-sidebar[data-corner="top-right"]{top:var(--map-control-top,54px);right:var(--map-control-right,12px);bottom:auto;left:auto}.workspace.map-expanded .map-control-sidebar[data-corner="bottom-left"]{top:auto;right:auto;bottom:var(--map-control-bottom,12px);left:var(--map-control-left,12px)}.workspace.map-expanded .map-control-sidebar[data-corner="bottom-right"]{top:auto;right:var(--map-control-right,12px);bottom:var(--map-control-bottom,12px);left:auto}
  </style>
<style>.map-layout-panel{padding:10px 12px}.map-layout-summary{display:grid;grid-template-columns:minmax(180px,1fr) auto;gap:12px;align-items:center;margin-bottom:10px}.map-layout-actions:empty{display:none}.map-layout-current{display:grid;gap:2px;min-width:0}.map-layout-current>span{color:var(--muted);font-size:10px;font-weight:800;letter-spacing:.08em;text-transform:uppercase}.map-layout-current>strong{overflow:hidden;color:var(--text);font-size:14px;text-overflow:ellipsis;white-space:nowrap}.map-layout-completeness{display:grid;grid-template-columns:auto auto;gap:0 6px;align-items:baseline;min-width:160px;padding:6px 10px;border:1px solid var(--line);border-radius:7px;background:rgba(255,255,255,.025)}.map-layout-completeness>strong{grid-row:1/3;color:var(--accent);font-size:23px;line-height:1}.map-layout-completeness>span{color:var(--text);font-size:11px;font-weight:800}.map-layout-completeness>small{color:var(--muted);font-size:10px}.map-layout-completeness.has-gaps{border-color:var(--gateway);background:rgba(244,201,93,.08)}.map-layout-completeness.has-gaps>strong{color:var(--gateway)}.map-layout-grid{padding-top:10px}.map-layout-field-action{display:grid;grid-template-columns:minmax(0,1fr) auto;grid-column:span 3;gap:7px;min-width:0}.map-layout-field-action>*{min-width:0;width:100%}.map-layout-field-action>button{width:auto;white-space:nowrap}.saved-layout-group{grid-template-columns:minmax(0,1fr) auto auto}@media(max-width:900px){.map-layout-summary{grid-template-columns:1fr auto}.map-layout-completeness{grid-row:2}.map-layout-field-action{grid-column:1/-1}}@media(max-width:620px){.map-layout-summary{grid-template-columns:1fr}.map-layout-completeness{grid-row:auto}.map-layout-field-action{grid-template-columns:minmax(0,1fr) auto}.saved-layout-group{grid-template-columns:minmax(0,1fr) auto}.saved-layout-group #setDefaultLayout{grid-column:1/-1;width:100%}}</style>
<style>.zoom-controls{box-sizing:border-box;width:calc(100% - 24px);max-width:none}.zoom-controls #toggleWorkspace{margin-left:auto}#toggleWorkspace{display:inline-flex;align-items:center;justify-content:center;width:44px;min-width:44px;height:38px;padding:0;font-size:22px;font-weight:900;line-height:1} .workspace.map-expanded{inset:0}.workspace.map-expanded>.map-panel{height:100vh;padding:0;border:0;border-radius:0;background:#08141d;box-shadow:none}.workspace.map-expanded>.map-panel>:not(.map-shell){display:none!important}.workspace.map-expanded .map-shell{position:relative;height:100vh}.workspace.map-expanded .zoom-controls{position:absolute;z-index:38;top:12px;left:50%;width:max-content;max-width:calc(100% - 430px);margin:0;transform:translateX(-50%);border-color:#49617d;background:rgba(8,20,29,.96);box-shadow:0 7px 18px rgba(0,0,0,.45)}.workspace.map-expanded .expanded-workspace-controls #toggleWorkspace{margin-left:0}#detailLevel,#overlayLegend{display:none!important}.workspace.map-expanded .zoom-controls #toggleEditMode{display:inline-flex;border-color:var(--accent);background:rgba(87,214,191,.12);color:var(--accent);font-weight:900}.workspace.map-expanded .zoom-controls #toggleEditMode[aria-pressed="true"]{background:var(--accent);color:#06191e}.workspace.map-expanded .canvas{border:0;border-radius:0}.workspace.map-expanded .map-shell>#details{top:var(--expanded-safe-top,58px);border-radius:8px 0 0 8px}body.map-expanded #nct-operator-guide{z-index:360}body.map-expanded #nct-guide-toggle{z-index:380}</style>
<style>.reach-path-actions{grid-column:1/-1;display:flex;flex-wrap:wrap;gap:7px}.reach-path-action{padding:6px 9px}</style>
<style>
.vlan-panel{grid-column:1/-1;color:var(--text);min-width:0;max-width:100%;font-size:13px}
.vlan-panel summary{font-weight:700;cursor:pointer}
.vlan-panel[open]{padding:8px 10px;border:1px solid var(--line);border-radius:8px;background:var(--panel)}
.vlan-tools,.vlan-key{display:flex;flex-wrap:wrap;align-items:center;gap:6px 12px;margin:6px 0}
.vlan-tools label{display:inline-flex;align-items:center;gap:6px;min-width:0;font-size:13px}
.vlan-tools input[type=color]{width:40px;height:28px;padding:2px}
.vlan-tools input[type=checkbox]{width:16px;height:16px}
.vlan-tools select{max-width:100%;width:auto;font-size:13px}
.vlan-panel .vlan-key button{font-size:12px;min-height:26px;padding:3px 7px}
.vlan-status{font-weight:650;overflow-wrap:anywhere}
.vlan-explain{color:var(--muted);margin-top:4px;line-height:1.45}
</style>
<style>.node.mission-special>rect,.group-host-row.mission-special rect{stroke:var(--accent)!important;stroke-width:3px!important;filter:drop-shadow(0 0 5px color-mix(in srgb,var(--accent) 70%,transparent))}#map.lod-overview .node.mission-special .node-title{font-size:13px}.mission-role-marker,.group-mission-role-marker{fill:var(--accent);font:800 11px ui-monospace,monospace;pointer-events:none}.mission-legend-marker{display:inline-flex;align-items:center;justify-content:center;min-width:34px;height:18px;padding:0 5px;border:2px solid var(--accent);border-radius:4px;color:var(--accent);font-size:10px;font-style:normal;font-weight:900;letter-spacing:.04em;line-height:1;box-shadow:0 0 5px color-mix(in srgb,var(--accent) 45%,transparent)}.mission-role-details{margin-top:12px;padding:11px;border:1px solid var(--line);border-radius:8px;background:color-mix(in srgb,var(--panel) 82%,var(--bg))}.mission-role-details h3{color:var(--accent)}.mission-role-details li{margin:7px 0}</style>
<style>.selected-object-summary{display:grid;grid-template-columns:minmax(0,1.2fr) repeat(4,minmax(0,1fr)) auto;gap:8px;align-items:center;margin:0 0 8px;padding:9px 11px;border:1px solid #3f6a7a;border-radius:9px;background:#0b1b25}.selected-object-summary[hidden]{display:none}.selected-object-summary strong{display:block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.selected-object-summary .compact-field{min-width:0;color:var(--muted);font-size:10px;text-transform:uppercase;letter-spacing:.04em}.selected-object-summary .compact-field span{display:block;overflow:hidden;margin-top:2px;color:var(--text);font-size:12px;font-weight:700;text-overflow:ellipsis;text-transform:none;white-space:nowrap}.selected-object-summary button{white-space:nowrap}
.map-endpoint-context{grid-column:1/-1;display:flex;align-items:center;gap:8px 16px;flex-wrap:wrap;min-width:0;font-size:13px;color:var(--muted);overflow-wrap:anywhere}
.map-endpoint-context .declared-roles{font-weight:700;color:var(--accent)}
.selected-object-summary .map-endpoint-context button{margin-left:auto;white-space:normal;overflow-wrap:anywhere;max-width:100%}
.workspace.map-expanded.details-collapsed .selected-object-summary{margin:var(--expanded-safe-top,70px) 12px 8px}.workspace.map-expanded.details-collapsed #openSelectedDetails{grid-column:1;grid-row:2;justify-self:start}.map-role-controls,.object-evidence{margin-top:12px;border:1px solid var(--line);border-radius:8px;background:#0a1720}.map-role-controls>summary,.object-evidence>summary{padding:10px 12px;color:#cce7f5;font-weight:800;cursor:pointer}.map-role-controls>.endpoint-controls,.object-evidence>.object-evidence-body{margin:0;padding:0 12px 12px}.map-control-note{grid-column:1/-1;margin:2px 0 0;color:var(--muted);font-size:10px}@media(max-width:980px){.selected-object-summary{grid-template-columns:repeat(2,minmax(0,1fr))}.selected-object-summary button{width:100%}}@media(max-width:620px){.selected-object-summary{grid-template-columns:1fr}}</style>
<style>.layout-dirty-bar{display:flex;align-items:center;gap:10px;margin:0 0 10px;padding:9px 11px;border:1px solid var(--gateway);border-radius:8px;background:rgba(244,201,93,.09)}.layout-dirty-bar[hidden]{display:none}.layout-dirty-bar strong{color:var(--gateway)}.layout-dirty-bar span{flex:1;color:var(--muted);font-size:11px}.layout-dirty-bar button{padding:7px 9px;font-size:11px}.map-save-markup{display:grid;gap:8px}.map-save-markup .map-control-grid{grid-template-columns:minmax(0,1fr) auto}.map-save-markup input{min-width:0;width:100%}.map-save-markup .markup-row{display:flex;flex-wrap:wrap;gap:6px}.map-save-markup .meta{margin:0}.unsaved-layout-dialog{width:min(620px,calc(100vw - 32px));border:1px solid #49617d;border-radius:12px;padding:0;background:#0b1b24;color:var(--text);box-shadow:0 24px 70px rgba(0,0,0,.7)}.unsaved-layout-dialog::backdrop{background:rgba(3,9,13,.72)}.unsaved-layout-dialog form{padding:20px}.unsaved-layout-dialog h2{margin:0 0 8px}.unsaved-layout-dialog p{color:var(--muted)}.unsaved-layout-dialog label{display:block;margin:12px 0 4px;font-weight:800}.unsaved-layout-dialog input{width:100%}.unsaved-layout-actions{display:flex;flex-wrap:wrap;gap:8px;margin-top:16px}.unsaved-layout-actions .stay{margin-left:auto}@media(max-width:700px){.layout-dirty-bar{align-items:stretch;flex-direction:column}.layout-dirty-bar button{width:100%}.unsaved-layout-actions .stay{margin-left:0}}</style>
<style>.wan-readiness-notice{display:flex;align-items:center;justify-content:space-between;gap:16px;margin:0 0 12px;padding:11px 14px;border:1px solid var(--warn);border-left:5px solid var(--warn);border-radius:9px;background:rgba(244,201,93,.09);color:var(--text)}.wan-readiness-notice[hidden]{display:none}.wan-readiness-notice strong,.wan-readiness-notice span{display:block}.wan-readiness-notice span{margin-top:2px;color:var(--muted);font-size:12px}.wan-readiness-notice a{flex:none;border:1px solid var(--warn);border-radius:7px;padding:8px 11px;color:var(--text);font-weight:800;text-decoration:none}.wan-readiness-notice a:hover{background:rgba(244,201,93,.14)}@media(max-width:700px){.wan-readiness-notice{align-items:flex-start;flex-direction:column}.wan-readiness-notice a{width:100%;text-align:center}}</style>
  <style id="map-scan-preparation-styles">
    .map-scan-preparation{margin:12px 0;padding:12px;border:1px solid var(--gateway);border-radius:9px;background:#242418;color:var(--text)}
    .map-scan-preparation h3{margin:0 0 5px;color:#ffe4a3}.map-scan-preparation p{margin:5px 0}.map-scan-preparation label{display:block;margin:9px 0 4px;color:#d7e6ec;font-size:11px;font-weight:800}.map-scan-preparation select{width:100%}
    aside#details .map-scan-preparation a.map-scan-action{display:inline-flex;align-items:center;justify-content:center;margin-top:9px;border:1px solid var(--accent)!important;border-radius:7px;background:var(--accent)!important;color:#07171b!important;padding:9px 12px;font-weight:850;text-decoration:none}
    .map-scan-preparation .map-scan-action[aria-disabled="true"]{opacity:.5;pointer-events:none}.map-scan-preparation code{overflow-wrap:anywhere}
    /* The expanded workspace is fixed and therefore ignores the main element's Guide margin. */
    body.nct-guide-open.map-expanded #mapWorkspace{
      right:calc(var(--nct-guide-reserve,350px) + 28px);
    }
    body.nct-guide-stacked.map-expanded{
      --nct-expanded-guide-height:34dvh;
    }
    body.nct-guide-stacked.map-expanded #mapWorkspace{top:var(--nct-header-height)}
    body.nct-guide-stacked.map-expanded #mapWorkspace>.map-panel,
    body.nct-guide-stacked.map-expanded #mapWorkspace .map-shell{height:100%}
    body.nct-guide-stacked.map-expanded:not(.nct-tutorial-active):has(>#nct-operator-guide[data-dock=top]:not([hidden])) #mapWorkspace{
      top:calc(var(--nct-header-height) + var(--nct-expanded-guide-height) + 16px);
    }
    body.nct-guide-stacked.map-expanded:not(.nct-tutorial-active):has(>#nct-operator-guide[data-dock=bottom]:not([hidden])) #mapWorkspace{
      bottom:calc(var(--nct-expanded-guide-height) + 16px);
    }
    body.nct-guide-stacked.map-expanded>#nct-operator-guide{
      position:fixed;inset:calc(var(--nct-header-height) + 8px) 12px auto;
      height:var(--nct-expanded-guide-height)!important;max-height:none;margin:0;z-index:360;
    }
    body.nct-guide-stacked.map-expanded>#nct-operator-guide[data-dock=bottom]{top:auto;bottom:8px}
  </style>
<script src="/assets/nct-session.js"></script></head>
<body>
  <header><div class="nct-brand" aria-label="NCT, Network Characterization Tool"><strong>NCT</strong><span><b>N</b>etwork <b>C</b>haracterization <b>T</b>ool</span></div></header>
  <main>
    <template id="mapCaptureTemplate">
      <section class="panel capture-coverage" id="mapCaptureCoverage" hidden aria-label="Sensor coverage and NAT evidence">
        <h2>Sensor coverage</h2>
        <p class="meta" id="mapCaptureStatus" role="status"></p>
        <div id="mapCaptureFeeds"></div>
        <div id="mapCaptureDetail" aria-live="polite"></div>
        <details>
          <summary>Record or revise a capture placement</summary>
          <form id="mapCapturePlacement" class="capture-form">
            <label class="capture-wide">Saved Arkime session link <input name="session" required placeholder="Open a saved session in Arkime and copy its link" aria-describedby="mapSessionContext"></label>
            <p id="mapSessionContext" class="capture-wide meta" role="status" hidden data-guide-heading="Saved session handoff" data-guide-note="Open saved session returns to the exact row. Verify the capture interface separately before recording a placement. For a comparison, confirm the first link and add a second saved session. A matching address alone cannot establish a common scope or a translation."></p>
            <label>Sensor location <input name="location" required maxlength="160" placeholder="Lab rack"></label>
            <label>Capture point <input name="capture_point" required maxlength="160" placeholder="Switch port or firewall link"></label>
            <label>Attachment and routing context <input name="attachment" required maxlength="160" placeholder="Device / interface / routing context"></label>
            <label>Saved Network <select name="saved_network_id"><option value="">Unplaced on graph</option></select></label>
            <label>Capture method <select name="method"><option value="unknown">Unknown</option><option value="span">SPAN / mirror port</option><option value="tap">Network tap</option><option value="other">Other</option></select></label>
            <label>Configured visibility <select name="visibility"><option value="unknown">Unknown</option><option value="local_and_gateway">Local and gateway traffic</option><option value="gateway_only">Gateway traffic only</option></select></label>
            <label>Capture direction <select name="direction"><option value="unknown">Unknown</option><option value="both">Both directions</option><option value="ingress">Ingress</option><option value="egress">Egress</option></select></label>
            <label>NAT side <select name="nat_side"><option value="unknown">Unknown</option><option value="inside">Inside</option><option value="translated">Translated</option></select></label>
            <label>Effective time with timezone <input name="effective_from" required placeholder="2026-11-22T14:00:00Z"></label>
            <label>Previous revision <input name="expected_revision" type="number" value="0" min="0" required></label>
            <label class="capture-wide">Filters and visibility limits <input name="limits" maxlength="500"></label>
            <label class="capture-wide">Saved device configuration link (optional) <input name="device_link" placeholder="Copy a link from Device Collection History"></label>
            <label>Capture device interface <input name="device_interface" maxlength="120"></label>
            <button type="submit">Save reviewed placement</button>
          </form>
        </details>
        <details>
          <summary>Compare retained sessions or inspect NAT</summary>
          <form id="mapCaptureCompare" class="capture-form">
            <label class="capture-wide"><span id="mapCaptureBeforeLabel">First saved session link</span> <input name="before" required></label>
            <label class="capture-wide"><span id="mapCaptureAfterLabel">Second saved session link</span> <input name="after" required></label>
            <label class="capture-wide"><span id="mapFirewallLinkLabel">Optional retained firewall runtime link</span> <input name="translation"></label>
            <label>Firewall evidence type <select name="kind"><option value="runtime">Runtime evidence</option><option value="config">Saved configuration</option></select></label>
            <details class="capture-wide" id="mapFirewallUpload">
              <summary>Save original firewall evidence</summary>
              <p class="meta">Choose the original timestamped runtime file, up to 2 MB. Native uploads currently support pfSense outbound IPv4 TCP. For a common runtime export, paste its file link from a verified firewall collection above.</p>
              <label>Device address from the verified firewall collection <input id="mapFirewallAddress" maxlength="255"></label>
              <label>Original firewall runtime file <input type="file" id="mapFirewallFile"></label>
              <button type="button" class="secondary" id="mapSaveFirewallEvidence">Save original firewall file</button>
              <p class="meta" id="mapFirewallUploadStatus" role="status"></p>
            </details>
            <button id="mapCompareCaptures" type="submit">Compare evidence</button>
          </form>
          <div id="mapCaptureComparison" aria-live="polite"></div>
        </details>
      </section>
    </template>
    <section class="map-inventory-bar" id="mapSummary" aria-label="Network inventory"><section class="summary"><div class="stat"><strong id="deviceCount">—</strong><span>Network devices</span></div><div class="stat"><strong id="interfaceCount">—</strong><span>Interfaces</span></div><div class="stat"><strong id="subnetCount">—</strong><span>Subnet groups</span></div><div class="stat"><strong id="hostCount">—</strong><span>Observed hosts</span></div><div class="stat"><strong id="macObservationCount">—</strong><span>MAC observations</span></div><div class="stat"><strong id="arpNeighborCount">—</strong><span>ARP neighbors</span></div><div class="stat"><strong id="topologyNeighborCount">—</strong><span>LLDP/CDP links</span></div></section><span class="sr-only" id="summaryCompact">Loading counts…</span><span class="sr-only">Offline OUI database supports retained MAC-vendor evidence. Routed endpoint MACs are learned from router/firewall neighbor-table evidence.</span></section>
    <section class="panel map-layout-panel" id="mapLayoutPanel" aria-label="Map layout workspace"><div class="map-layout-summary"><div class="map-layout-current"><span>Current layout</span><strong id="currentLayoutName">Unsaved working layout</strong></div><div class="map-layout-completeness" id="mapLayoutCompleteness" aria-live="polite"><strong id="mapMissingCount">0</strong><span>objects off canvas</span><small><b id="parkingCountCompact">0</b> parked · <b id="hiddenCountCompact">0</b> hidden</small></div><div class="map-layout-actions" id="workspaceToggleHome"><button id="toggleWorkspace" aria-pressed="false">Expand workspace</button></div></div><div id="layoutDirtyBar" class="layout-dirty-bar" role="status" hidden><strong>Unsaved map changes</strong><span id="layoutDirtyMessage">Save this work before loading another layout or leaving Map.</span><button id="saveCurrentLayout" type="button">Save changes</button><button id="discardLayoutChanges" class="secondary" type="button">Discard changes</button></div><div id="layoutControlGrid" class="map-layout-grid"></div></section>
    <section id="wanReadinessNotice" class="wan-readiness-notice" role="status" hidden><div><strong>WAN gateway not identified</strong><span>Outside orientation and Internet-path assessment may be incomplete. Designate the gateway, or mark the network as intentionally air-gapped.</span></div><a href="/device-config#wanDesignationPanel">Open WAN Designation</a></section>
    <div class="workspace" id="mapWorkspace">
      <section class="panel map-panel"><section id="reachFocusPanel" class="reach-focus-panel" hidden><div><h2 id="reachFocusTitle">Reach path focus</h2><p id="reachFocusSummary"></p></div><button id="exitReachFocus" class="secondary" type="button">Exit Reach view</button><div id="reachPathKey" class="reach-path-key"></div><details><summary>Outcome and supporting evidence</summary><div id="reachFocusEvidence" class="reach-focus-evidence"></div><div id="reachFocusCaveats"></div></details></section><div class="map-toolbar"><input id="search" type="search" placeholder="Find an IP, hostname, MAC, OS, service, port, or Saved Network"><button id="refresh">Refresh map</button><button id="expandAll" class="secondary">Expand all</button><button id="collapseAll" class="secondary">Collapse all</button><label for="endpointSort" class="sr-only">Grouped endpoint sort and breakdown</label><select id="endpointSort"><option value="ip">Sort by IP</option><option value="hostname">Group / sort by hostname</option><option value="os">Group / sort by OS</option></select><button id="resetLayout" class="secondary">Reset layout</button><button id="clear" class="secondary">Clear filter</button></div><details class="evidence-files-drawer"><summary>Evidence files</summary><div class="evidence-files-body"><p class="meta">Browse retained scan, import, and device-configuration artifacts without mixing file access into the map-editing controls.</p><label for="fileNavigator" class="sr-only">Stored files</label><select id="fileNavigator"><option value="">Browse stored files…</option></select><div id="fileBrowser" class="file-browser" hidden></div></div></details><div id="notice" role="status" aria-live="polite">Loading saved topology evidence…</div><div class="legend" id="mapLegendItems"></div><div class="map-shell"><div id="expandedWorkspaceControls" class="expanded-workspace-controls" hidden></div><div class="zoom-controls" aria-label="Map scaling controls"><span class="label">Map scale</span><button id="zoomOut" class="secondary" aria-label="Zoom out">−</button><button id="zoomReset" class="secondary" aria-label="Reset zoom"><span id="zoomValue">100%</span></button><button id="zoomIn" class="secondary" aria-label="Zoom in">+</button><button id="zoomFit" class="secondary">Fit devices</button><span id="detailLevel" class="status-pill">Full detail</span><span id="selectionStatus" class="status-pill selection-status" hidden></span></div><section id="selectedObjectSummary" class="selected-object-summary" aria-label="Selected object summary" hidden></section><div id="wanBoundaryMarker" class="wan-boundary-marker" role="status" hidden><strong>WAN</strong><span id="wanBoundaryInterface"></span></div><div class="canvas" id="mapCanvas"><svg id="map" role="img" aria-label="Spider-web network topology generated from saved analyzer evidence"></svg></div><div class="minimap" id="minimap"><svg id="miniMap" role="img" aria-label="Minimap overview of the mission workspace"></svg></div></div><div id="warnings" class="warnings"></div></section>
      <aside class="panel" id="details" data-guide-context="map-object-details" tabindex="0"><h2>Device details</h2><div class="details-empty">Select a connection, device, subnet, or host on the map.</div></aside>
    </div>
    <section class="panel map-task-panel" id="mapFilesPanel"><div class="map-task-intro"><h2>Retained map files and exports</h2><p class="meta">Browse retained map evidence or export the current map presentation without mixing file management into the map canvas.</p></div><p id="mapFilesStatus" class="status warn" role="status" aria-live="polite">Loading current map data for export…</p><button id="retryMapLoad" class="secondary" type="button" hidden>Retry map data</button><div class="map-control-grid"><div style="grid-column:1/-1"><label for="mapFileScope">Viewing scope · also changes the board</label><select id="mapFileScope" autocomplete="off"><option value="">All scopes</option></select><p id="mapExportSummary" role="status"></p><p class="meta" data-guide-heading="Export contents" data-guide-note="Scoped JSON includes all unambiguous retained nodes and links in one scope, even those hidden on the board. It omits evidence details, annotations, manual cards and layout. SVG follows the board and may include analyst markup.">Scoped JSON includes hidden items in that scope. SVG may include analyst annotations.</p></div></div><div id="exportControlGrid" class="map-control-grid"><button id="previewVisio" class="secondary" type="button" disabled>Preview Visio export</button></div><p class="meta">For an editable Microsoft Visio drawing (.vsdx), preview one scope in Technical Map and choose which labels to share.</p></section>
  </main>
  <dialog id="unsavedLayoutDialog" class="unsaved-layout-dialog"><form method="dialog"><h2>Unsaved map changes</h2><p id="unsavedLayoutPrompt">Choose what to do with the current map edits.</p><label for="unsavedNewLayoutName">Name for a new personal layout</label><input id="unsavedNewLayoutName" maxlength="120" placeholder="New layout name"><div class="unsaved-layout-actions"><button id="unsavedOverwrite" type="button">Save changes</button><button id="unsavedSaveAsNew" type="button">Save as new</button><button id="unsavedDiscard" class="secondary" type="button">Discard changes</button><button id="unsavedStay" class="secondary stay" type="button">Stay on Map</button></div></form></dialog>
{MANUAL_MAP}
{PRESET_DIALOG}
{LINE_DIALOG}
{TECHNICAL_DIALOG}
<script>
const $=id=>document.getElementById(id);
const esc=value=>String(value??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const wanBoundaryMarkerNode=$('wanBoundaryMarker'),wanBoundaryRail=document.createElement('div');wanBoundaryRail.id='wanBoundaryRail';wanBoundaryRail.className='wan-boundary-rail';wanBoundaryRail.hidden=true;wanBoundaryMarkerNode.parentNode.insertBefore(wanBoundaryRail,wanBoundaryMarkerNode);wanBoundaryRail.append(wanBoundaryMarkerNode);
  document.querySelector('.map-shell')?.insertAdjacentHTML('afterbegin','<div class="details-control"><label for="workspaceSize" hidden>Workspace size</label><select id="workspaceSize" hidden><option value="4" selected>Large network · 4× area</option></select><label for="minimapSize">Minimap</label><select id="minimapSize"><option value="small">Small</option><option value="medium" selected>Medium</option><option value="large">Large</option></select><button id="toggleMinimap" class="secondary" aria-pressed="true">Hide minimap</button><button id="toggleDetails" class="secondary" aria-pressed="false" title="Keep details hidden, including for selected objects">Details: Auto</button></div>');
  document.querySelector('.zoom-controls')?.insertAdjacentHTML('afterend','<div id="selectionTools" class="selection-tools" hidden><button id="clearSelection" class="secondary" title="Escape" aria-keyshortcuts="Escape">Clear selection</button><button id="fitSelection" class="secondary" title="F" aria-keyshortcuts="F">Fit selection</button><button id="toggleSelectionLock" class="secondary" title="L" aria-keyshortcuts="L">Lock</button><button id="alignRow" class="secondary" title="Shift+R" aria-keyshortcuts="Shift+R">Align row</button><button id="alignColumn" class="secondary" title="Shift+C" aria-keyshortcuts="Shift+C">Align column</button><button id="distributeSelection" class="secondary">Distribute</button><button id="arrangeSelection" class="secondary">Arrange</button><button id="hideSelection" class="secondary">Hide selected</button></div>');
  document.querySelector('#selectionTools')?.insertAdjacentHTML('beforeend','<button id="parkSelection" class="secondary edit-only">Park selected</button>');
  document.querySelector('#selectionTools')?.insertAdjacentHTML('afterend','<div id="edgeTools" class="edge-tools" hidden><span id="edgeSelectionLabel" class="edge-selection-label">Connection selected</span><label for="edgeRouteStyle">Style</label><select id="edgeRouteStyle"><option value="inherit">Use map default</option><option value="direct">Direct</option><option value="orthogonal">Right-angle</option><option value="curved">Curved</option></select><label for="edgeDirection">Route</label><select id="edgeDirection"><option value="auto">Auto</option><option value="vertical">Vertical first</option><option value="horizontal">Horizontal first</option></select><button id="centerEdgeBend" class="secondary">Center bend</button><button id="clearEdgeSelection" class="secondary">Done</button></div>');
  document.querySelector('#edgeTools')?.insertAdjacentHTML('afterend','<div id="annotationTools" class="annotation-tools" hidden><label for="annotationText">Annotation text</label><input id="annotationText" type="text" maxlength="120" placeholder="Annotation text"><span class="meta annotation-edit-hint">Double-click map text to edit. Enter saves; Escape cancels.</span><label for="selectedAnnotationColor">Color</label><input id="selectedAnnotationColor" type="color" value="#57d6bf"><label for="annotationShape">Shape</label><select id="annotationShape"><option value="rectangle">Box</option><option value="ellipse">Ellipse</option><option value="label">Text</option></select><label for="annotationRotation">Rotation</label><input id="annotationRotation" type="number" min="-180" max="180" step="1" value="0" title="Rotate the whole grouped shape"><button id="mergeAnnotations" class="secondary" title="Group the selected box or ellipse with every touching shape while retaining each outline">Group touching shapes</button><button id="deleteAnnotation" class="secondary" title="Delete or Backspace" aria-keyshortcuts="Delete Backspace">Delete</button><button id="clearAnnotationSelection" class="secondary">Done</button></div>');
document.querySelector('.map-toolbar #search')?.insertAdjacentHTML('afterend','<span class="search-nav"><span id="searchResultCount" class="meta">0 results</span><button id="searchPrevious" class="secondary" aria-label="Previous search result" title="Previous search result">↑</button><button id="searchNext" class="secondary" aria-label="Next search result" title="Next search result">↓</button><button id="toggleIsolate" class="secondary" aria-pressed="false" title="Hide devices, hosts, and connections that do not match the current search">Isolate</button></span>');
document.querySelector('.map-toolbar #clear')?.insertAdjacentHTML('afterend','<button id="exportMapSvg" class="secondary" title="Download the current visible map as a portable vector image" disabled>Export map SVG</button><button id="exportMapJson" class="secondary" title="Download the selected scope as a compact graph" disabled>Export this scope · JSON</button><button id="exportMapFull" class="secondary" disabled>Full map · all scopes JSON</button>');
document.querySelector('.map-toolbar #resetLayout')?.insertAdjacentHTML('beforebegin','<button id="undoLayout" class="secondary" disabled>Undo</button><button id="redoLayout" class="secondary" disabled>Redo</button><label for="layoutPreset" class="sr-only">Map layout</label><select id="layoutPreset" aria-label="Map layout"><option value="hierarchy">Hierarchy</option><option value="web">Spider web</option><option value="grid" hidden disabled>Saved arrangement</option></select>');
document.querySelector('.map-toolbar #resetLayout')?.insertAdjacentHTML('beforebegin','<button id="toggleEditMode" class="secondary" aria-pressed="false">Enter edit mode</button>');
document.querySelector('.map-toolbar #layoutPreset')?.insertAdjacentHTML('afterend','<input id="layoutName" class="layout-name" placeholder="Layout name" aria-label="Layout name"><select id="savedLayouts" aria-label="Personal and shared layouts"><option value="">Personal and shared layouts…</option></select><button id="setDefaultLayout" class="secondary" disabled aria-label="Set selected layout as default" title="Set selected layout as the one that opens first">☆</button><button id="saveLayout" class="secondary">Save layout</button><button id="loadLayout" class="secondary" disabled>Load</button><button id="deleteLayout" class="secondary" disabled>Delete</button><button id="shareLayout" class="secondary" disabled hidden>Publish layout</button>');
document.querySelector('.map-toolbar #endpointSort')?.insertAdjacentHTML('afterend','<label for="overlayMode" class="sr-only">Analytical overlay</label><select id="overlayMode"><option value="none">Overlay: None</option><option value="os">Overlay: OS families</option><option value="exposure">Overlay: Service exposure</option><option value="gaps">Overlay: Identity gaps</option><option value="speed">Overlay: Port speeds</option><option value="scopes">Overlay: Interface scopes</option></select>');
document.querySelector('.map-toolbar #overlayMode')?.insertAdjacentHTML('afterend','<label for="edgeStyle" class="sr-only">Connection line style</label><select id="edgeStyle"><option value="direct">Lines: Direct</option><option value="orthogonal">Lines: Right-angle trunks</option><option value="hybrid">Lines: Hybrid backbone</option><option value="curved">Lines: Curved</option></select><label for="gatewayGrouping" class="sr-only">Gateway and subnet presentation</label><select id="gatewayGrouping"><option value="separate">Gateway groups: Separate</option><option value="joined">Gateway groups: Joined</option></select><label for="transitVisibility" class="sr-only">Point-to-point transit network label visibility</label><select id="transitVisibility"><option value="hide">/30 and /31 labels: Hidden</option><option value="show">/30 and /31 labels: Shown</option></select><label for="gridSnap" class="sr-only">Object grid snapping</label><select id="gridSnap"><option value="0">Grid: Off</option><option value="20">Grid: 20 px</option><option value="40">Grid: 40 px</option></select><label for="lineMagnet" class="sr-only">Nearby connection alignment</label><select id="lineMagnet"><option value="on">Line magnets: On</option><option value="off">Line magnets: Off</option></select>');
  document.querySelector('.map-toolbar #lineMagnet')?.insertAdjacentHTML('afterend','<span class="markup-actions"><label for="markupColor">Markup</label><input id="markupColor" type="color" value="#57d6bf" title="Annotation color"><button id="addManualDevice" class="secondary">+ Device</button><button id="addText" class="secondary">+ Text</button><button id="addBox" class="secondary">+ Box</button><button id="addEllipse" class="secondary">+ Ellipse</button></span>');
$('gatewayGrouping').insertAdjacentHTML('afterend','<label for="wanGatewayPresentation" class="sr-only">WAN gateway presentation</label><select id="wanGatewayPresentation"><option value="portal">WAN gateway: Portal</option><option value="top">WAN gateway: Top anchor</option></select>');
document.querySelector('.zoom-controls #zoomFit')?.insertAdjacentHTML('afterend','<button id="toggleLasso" class="secondary" aria-pressed="false">Box select</button>');
document.querySelector('.zoom-controls')?.insertAdjacentHTML('beforeend','<span id="overlayLegend" class="status-pill">No analytical overlay</span>');
const workspaceExpandButton=$('toggleWorkspace');document.querySelector('.zoom-controls')?.append(workspaceExpandButton);workspaceExpandButton.textContent='↗';workspaceExpandButton.setAttribute('aria-label','Expand workspace');workspaceExpandButton.title='Expand workspace';
  $('zoomOut').title='Minus (−)';$('zoomOut').setAttribute('aria-keyshortcuts','-');$('zoomReset').title='Reset zoom · Use the wheel to zoom';$('zoomIn').title='Plus (+)';$('zoomIn').setAttribute('aria-keyshortcuts','+');$('zoomFit').title='F';$('zoomFit').setAttribute('aria-keyshortcuts','F');$('toggleLasso').title='B';$('toggleLasso').setAttribute('aria-keyshortcuts','B');$('gridSnap').title='G · Cycle grid snapping';$('gridSnap').setAttribute('aria-keyshortcuts','G');$('lineMagnet').title='Snap a moved bend onto a nearby compatible trunk lane without changing topology evidence';$('edgeDirection').title='A Auto · V Vertical first · H Horizontal first';$('centerEdgeBend').title='C · Center selected connection bend';$('undoLayout').setAttribute('aria-keyshortcuts','Control+Z');$('redoLayout').setAttribute('aria-keyshortcuts','Control+Y');
  ['undoLayout','redoLayout','deleteLayout','shareLayout','resetLayout','toggleLasso'].forEach(id=>$(id)?.classList.add('map-edit-only'));document.querySelector('.markup-actions')?.classList.add('map-edit-only');
document.body.insertAdjacentHTML('beforeend','<div id="mapContextMenu" class="context-menu" role="menu" hidden><button data-context-action="copy">Copy address / MAC</button><button data-context-action="fit">Fit this selection</button><button data-context-action="lock">Lock / unlock</button><button data-context-action="external-wan">Mark as External WAN gateway</button><button data-context-action="wan">Set WAN anchor</button><button data-context-action="hide">Hide object</button><button data-context-action="branch">Select dependent branch</button><button data-context-action="endpoints">Expand / collapse endpoints</button></div>');
document.querySelector('.legend')?.insertAdjacentHTML('afterend','<details id="hiddenObjectsPanel" class="hidden-objects" hidden><summary>Hidden objects <span id="hiddenObjectCount" class="hidden-object-count">0 hidden</span></summary><div id="hiddenObjectsList" class="hidden-object-list"></div><button id="restoreAllHidden" class="secondary restore-all">Restore all hidden objects</button></details>');
document.querySelector('#hiddenObjectsPanel')?.insertAdjacentHTML('afterend','<details id="parkingLot" class="parking-lot" open><summary>Map parking lot <span id="parkingSummary" class="parking-summary">0 parked</span></summary><div class="parking-actions"><button id="startBlankMap" class="secondary">Start with blank canvas</button><button id="parkAllUnlocked" class="secondary">Park all unlocked</button><button id="placeAllParked" class="secondary">Place all</button><button id="finishEditMode" class="secondary">Done editing</button><span class="meta">New infrastructure is parked automatically when a saved layout has locked objects. Endpoints stay grouped inside their subnet.</span></div><div id="connectionQueue"></div><div id="parkingGroups" class="parking-groups"></div></details>');
document.querySelector('.map-shell')?.insertAdjacentHTML('beforeend','<aside id="mapControlSidebar" class="map-control-sidebar" data-corner="top-right" aria-label="Map controls" hidden><div class="map-control-header" title="Drag and release near a corner to snap this window"><strong>Map controls · drag to move</strong><button id="closeMapControls" class="secondary" type="button">Close</button></div><details class="map-control-group" open><summary>Map features</summary><div id="featureControlGrid" class="map-control-grid"></div></details><div id="presentationControlSlot"></div></aside><aside id="mapLegendOverlay" class="map-legend-overlay" aria-label="Map legend" hidden></aside>');
$('mapControlSidebar')?.querySelector('.map-control-group')?.insertAdjacentHTML('afterend','<details class="map-control-group map-save-markup" open><summary>Save And Markup</summary><div class="map-control-grid"><input id="expandedLayoutName" maxlength="120" placeholder="New layout name" aria-label="New layout name in expanded workspace"><button id="expandedSaveAsNew" type="button">Save as new</button><button id="expandedSaveCurrent" type="button">Save changes</button><button id="reviewHiddenObjects" class="secondary" type="button">Review hidden objects</button></div><div class="markup-row"><button id="expandedAddText" class="secondary" type="button">+ Text</button><button id="expandedAddBox" class="secondary" type="button">+ Box</button><button id="expandedAddEllipse" class="secondary" type="button">+ Ellipse</button></div><p class="meta">Double-click map text to edit it. Hidden objects can be restored without changing retained evidence.</p></details>');
const moveMapControl=(id,target)=>{const node=$(id),slot=$(target);if(node&&slot)slot.append(node);};
$('reachPathKey').insertAdjacentHTML('beforebegin','<div class="reach-path-actions"><button id="showAllReachPaths" class="secondary reach-path-action" type="button">Show all paths</button><button id="showActiveReachPath" class="secondary reach-path-action" type="button">Assessed path only</button></div>');
$('showAllReachPaths').onclick=()=>setReachPathVisibility('all');
$('showActiveReachPath').onclick=()=>setReachPathVisibility('active');
['toggleEditMode','undoLayout','redoLayout','layoutPreset','layoutName','savedLayouts','setDefaultLayout','saveLayout','loadLayout','deleteLayout','shareLayout','resetLayout'].forEach(id=>moveMapControl(id,'layoutControlGrid'));
const layoutGrid=$('layoutControlGrid'),newLayoutGroup=document.createElement('div'),savedLayoutGroup=document.createElement('div');newLayoutGroup.className='map-layout-field-action new-layout-group';savedLayoutGroup.className='map-layout-field-action saved-layout-group';newLayoutGroup.append($('layoutName'),$('saveLayout'));savedLayoutGroup.append($('savedLayouts'),$('loadLayout'),$('setDefaultLayout'));layoutGrid.append($('toggleEditMode'),$('layoutPreset'),newLayoutGroup,savedLayoutGroup,$('undoLayout'),$('redoLayout'),$('deleteLayout'),$('shareLayout'),$('resetLayout'));
document.querySelector('.zoom-controls').insertAdjacentHTML('afterbegin','<div class="map-view-switch" role="group" aria-label="Map view"><span aria-current="true">Standard</span><button type="button" id="openTechnical" class="secondary" title="Technical topology" disabled>Technical</button></div>');
$('layoutPreset').insertAdjacentHTML('afterend','<button type="button" id="openPresets" class="secondary" disabled>Map presets</button><button type="button" id="arrangeUnlocked" class="secondary map-edit-only">Arrange unlocked</button>');
$('saveLayout').textContent='Save as new';$('saveLayout').title='Create a new personal layout. Saving changes to the loaded layout uses the separate Save changes action.';
const markup=document.querySelector('.markup-actions');if(markup)$('layoutControlGrid').append(markup);
$('featureControlGrid').insertAdjacentHTML('beforeend','<div style="grid-column:1/-1"><label for="mapScopeFilter">Viewing scope</label><select id="mapScopeFilter" style="width:100%;min-width:0" autocomplete="off"><option value="">All scopes</option></select></div>');
['expandAll','collapseAll','endpointSort','overlayMode','edgeStyle','gatewayGrouping','wanGatewayPresentation','transitVisibility','lineMagnet'].forEach(id=>moveMapControl(id,'featureControlGrid'));
$('wanGatewayPresentation')?.insertAdjacentHTML('afterend','<p class="map-control-note"><strong>Display only:</strong> Portal and Top anchor change how an already designated gateway is drawn. Use WAN Designation to choose the gateway used by Reach.</p>');
['exportMapJson','exportMapSvg','exportMapFull'].forEach(id=>moveMapControl(id,'exportControlGrid'));
const evidenceDrawer=document.querySelector('.evidence-files-drawer');if(evidenceDrawer)$('exportControlGrid').append(evidenceDrawer);$('presentationControlSlot').append($('selectionTools'),$('edgeTools'),$('annotationTools'),$('hiddenObjectsPanel'),$('parkingLot'));
const legend=document.querySelector('.legend');if(legend)$('mapLegendOverlay').append(legend);
function updateLayoutWorkspaceStatus(){const active=activeNamedLayout(),draft=$('layoutName').value.trim(),parked=parkedNodeIds.size,hidden=hiddenNodeIds.size,missing=parked+hidden,status=$('mapLayoutCompleteness'),base=active?.name||(!cleanLayoutSnapshot&&draft)||'Unsaved working layout';$('currentLayoutName').textContent=`${base}${workingLayoutDirty?' · unsaved changes':''}`;$('parkingCountCompact').textContent=String(parked);$('hiddenCountCompact').textContent=String(hidden);$('mapMissingCount').textContent=String(missing);status.classList.toggle('has-gaps',missing>0);status.title=missing?`${parked} parked and ${hidden} hidden objects are not currently shown on the canvas.`:'Every retained map object is currently represented on the canvas.';}
const mapLayoutStatusObserver=new MutationObserver(updateLayoutWorkspaceStatus);mapLayoutStatusObserver.observe($('parkingSummary'),{childList:true,characterData:true,subtree:true});mapLayoutStatusObserver.observe($('hiddenObjectCount'),{childList:true,characterData:true,subtree:true});mapLayoutStatusObserver.observe($('savedLayouts'),{childList:true,subtree:true});$('layoutName').addEventListener('input',updateLayoutWorkspaceStatus);$('savedLayouts').addEventListener('change',updateLayoutWorkspaceStatus);
$('zoomFit').insertAdjacentHTML('afterend','<button id="toggleMapControls" class="secondary" aria-pressed="false">Map controls</button><button id="toggleLegend" class="secondary" aria-pressed="false">Show legend</button>');
$('zoomFit').insertAdjacentElement('afterend',$('gridSnap'));
$('detailLevel').before($('minimapSize'),$('toggleMinimap'),$('toggleDetails'));
  const svgNS='http://www.w3.org/2000/svg',mapTopInset=28,layoutStorageKey='nct-map-layouts-v1',defaultLayoutStorageKey='nct-map-default-layout-v1',reachMapStorageKey='nct-reach-map-focus-v1'; let topology=null,mapSnapshotReady=false,mapLoadPromise=null,lastSuccessfulMapSnapshot=null,parkingView=null,parkingFocusId=null, selectedId=null, selectedEdgeId=null,selectedAnnotationId=null,annotationClickRenderTimer=null, viewNodes=new Map(), groupHosts=new Map(),gatewayCompanions=new Map(),parkingLinkCounts=new Map(), storedLocations=[],serverLayouts=[],serverWorkspaceEnabled=false,serverWorkspaceAnalyst=null,zoomLevel=1,mapSize={width:1120,height:720},currentPositions=new Map(),currentNodeElements=new Map(),expandedMapExtent=null,workspaceAreaScale=4,gridSize=0,lineMagnet=true,gatewayGrouping='separate',wanGatewayPresentation='portal',showPointToPointTransit=false,protectLockedLayout=false,editMode=false,panState=null,minimapDragging=false,minimapVisible=true,detailsSuppressed=false,lassoMode=false,lassoState=null,defaultEndpointSort='ip',layoutMode='hierarchy',overlayMode='none',edgeStyle='orthogonal',searchMatches=[],searchIndex=-1,isolateMatches=false,contextNodeId=null,wanAnchor=null,secondaryWanAnchor=null,externalWanGatewayId=null,externalWanGateways=[],wanUplinkElement=null,wanUplinkTerminal=null,reachFocus=null,reachFocusPendingFit=false; const selectedNodeIds=new Set(),lockedNodeIds=new Set(),hiddenNodeIds=new Set(),parkedNodeIds=new Set(),layoutBaselineNodeIds=new Set(),reachFocusNodeIds=new Set(),externalWanGatewayIds=new Set(),endpointModes=new Map(),endpointStyles=new Map(),endpointTypes=new Map(),endpointSortModes=new Map(),manualPositions=new Map(),groupedSizes=new Map(),edgeRoutes=new Map(),annotations=new Map(),reachFocusPathNodeIds=new Map(),reachFocusNodeColors=new Map(),reachFocusEdgeColors=new Map(),undoStack=[],redoStack=[],expandedGroups={has:id=>endpointModes.has(id)};
let activeLayoutKey=null,cleanLayoutSnapshot=null,cleanLayoutFingerprint=null,workingLayoutDirty=false,pendingLayoutTransition=null,layoutSaveInFlight=false,layoutTopologyBaselineEstablished=false;
const mapControlCornerStorageKey='nct-map-controls-corner-v1',mapControlCorners=new Set(['top-left','top-right','bottom-left','bottom-right']);
function svgEl(name,attrs={}) { const element=document.createElementNS(svgNS,name); for(const [key,value] of Object.entries(attrs)) element.setAttribute(key,String(value)); return element; }
function short(value,length=27) { value=String(value||''); return value.length>length?value.slice(0,length-1)+'…':value; }
function mapEntries(value) { return Object.fromEntries([...(value||new Map()).entries()]); }
function setMapExportReady(ready,message,kind=ready?'good':'warn') { $('openTechnical').disabled=$('previewVisio').disabled=!ready; $('exportMapSvg').disabled=!ready;updateMapExportSummary(ready);const status=$('mapFilesStatus');status.textContent=message;status.className=`status ${kind}`; }
// The board can combine capture overlays, manual cards and multi-scope objects.
// Construct a minimal graph from retained evidence only. Never copy nested records.
function scopedMapGraph(source,scopeId,label){
  if(!source||!scopeId||scopeId==='unresolved')return null;
  const duplicate=new Set(),seen=new Set(),ids=new Map(),nodes=[],edges=[];
  for(const node of source.nodes){
    if(seen.has(node.id))duplicate.add(node.id);
    seen.add(node.id);
  }
  const consistent=item=>[item.scope_ids,item.capture_scope_ids].every(list=>
    list==null||(Array.isArray(list)&&list.every(id=>id===scopeId)))&&
    [item.scope_id,item.collection_scope_id,item.scope?.scope_id].every(id=>id==null||id===scopeId);
  for(const node of source.nodes){
    if(!node.id||duplicate.has(node.id)||node.scope_id!==scopeId||!consistent(node))continue;
    const id='node-'+(nodes.length+1),record={id,scope_id:scopeId};
    if(node.declaration_only)record.declaration_only=true;
    ids.set(node.id,id);
    for(const key of ['kind','type','label','ip','address','network','hostname']){
      if(typeof node[key]==='string')record[key]=node[key];
    }
    nodes.push(record);
  }
  for(const edge of source.edges){
    if(!ids.has(edge.source)||!ids.has(edge.target)||!consistent(edge))continue;
    const record={source:ids.get(edge.source),target:ids.get(edge.target)};
    for(const key of ['kind','relation'])if(typeof edge[key]==='string')record[key]=edge[key];
    const review=edge.link_review;
    if(review&&review.state!=='inferred')record.link_review={state:review.state,medium:review.medium||null};
    edges.push(record);
  }
  return {scope_id:scopeId,scope_label:label,nodes,edges};
}
function selectedMapGraph(){
  const scope=$('mapScopeFilter').value;
  return mapDisplayScopes.has(scope)?scopedMapGraph(topology,scope,mapDisplayScopes.get(scope)):null;
}
function mapExportCount(count,unit){return count+' '+unit+(count===1?'':'s')}
function mapExportCounts(graph){return mapExportCount(graph.nodes.length,'retained node')+' · '+mapExportCount(graph.edges.length,'link')}
function updateMapExportSummary(ready=mapSnapshotReady){
  const graph=ready?selectedMapGraph():null;
  $('exportMapJson').disabled=!graph?.nodes.length;
  $('exportMapFull').disabled=!ready;
  $('mapExportSummary').textContent=!ready?'Waiting for a verified map.':!graph?
    'Choose one named scope for a scoped JSON file.':graph.scope_label+' · '+mapExportCounts(graph);
}
function exportMapData() {
  const graph=mapSnapshotReady?selectedMapGraph():null;
  if(!graph?.nodes.length){updateMapExportSummary();return}
  NCTExport.json('NCT-Map-Scope',{exported_at:new Date().toISOString(),export_kind:'single_scope',topology:graph});
  setMapExportReady(true,'Scoped JSON download started for '+graph.scope_label+'.');
}
function exportFullMapData() { if(!mapSnapshotReady||!topology){setMapExportReady(false,'Map data is not ready. NCT is still loading and validating the retained topology.','warn');return;} const names=[...mapDisplayScopes.values()];if(!confirm('Download the full map for all scopes?\n'+mapExportCount(names.length,'scope')+' · '+mapExportCounts(topology)+'\n'+names.slice(0,8).join(', ')+(names.length>8?' …':'')+'\nIncludes hidden records, manual cards, annotations and saved positions regardless of the viewing filter.'))return; NCTExport.json('NCT-Map-All-Scopes',{exported_at:new Date().toISOString(),export_kind:'full_map',topology,presentation:{layout_mode:layoutMode,overlay_mode:overlayMode,edge_style:edgeStyle,gateway_grouping:gatewayGrouping,wan_gateway_presentation:wanGatewayPresentation,workspace_area_scale:workspaceAreaScale,zoom_level:zoomLevel,positions:mapEntries(currentPositions),manual_positions:mapEntries(manualPositions),grouped_sizes:mapEntries(groupedSizes),endpoint_modes:mapEntries(endpointModes),endpoint_sort_modes:mapEntries(endpointSortModes),edge_routes:mapEntries(edgeRoutes),annotations:mapEntries(annotations),manual_devices:mapEntries(manualDevices),locked_node_ids:[...lockedNodeIds],hidden_node_ids:[...hiddenNodeIds],parked_node_ids:[...parkedNodeIds],wan_anchor:wanAnchor,external_wan_gateway_id:externalWanGatewayId}});setMapExportReady(true,'Map data download started.','good'); }
function exportMapImage() { if(!mapSnapshotReady||!topology){setMapExportReady(false,'Map data is not ready. NCT is still loading and validating the retained topology.','warn');return;} const source=$('map'),clone=source.cloneNode(true),sourceNodes=[source,...source.querySelectorAll('*')],cloneNodes=[clone,...clone.querySelectorAll('*')],properties=['fill','stroke','stroke-width','stroke-dasharray','stroke-linecap','stroke-linejoin','opacity','font-family','font-size','font-weight','paint-order'];sourceNodes.forEach((node,index)=>{const copy=cloneNodes[index];if(!copy)return;const style=getComputedStyle(node);if(style.display==='none')copy.style.display='none';for(const property of properties){const value=style.getPropertyValue(property);if(value)copy.style.setProperty(property,value)}});clone.querySelectorAll('.edge-hit,.edge-route-handle,.group-resize-handle,.lasso-box,.line-label-hidden,.line-count.split').forEach(node=>node.remove());clone.setAttribute('xmlns',svgNS);const viewBox=clone.getAttribute('viewBox')||`0 0 ${mapSize.width} ${mapSize.height}`,parts=viewBox.split(/\s+/).map(Number),background=document.createElementNS(svgNS,'rect');background.setAttribute('x',String(parts[0]||0));background.setAttribute('y',String(parts[1]||0));background.setAttribute('width',String(parts[2]||mapSize.width));background.setAttribute('height',String(parts[3]||mapSize.height));background.setAttribute('fill','#09151d');clone.insertBefore(background,clone.firstChild);NCTExport.download('NCT-Map','svg',new XMLSerializer().serializeToString(clone),'image/svg+xml;charset=utf-8');setMapExportReady(true,'Map SVG download started.','good'); }
const reachPathColors={active:'#57d6bf',active_failover:'#35d0f2',equal_cost:'#73bfff',standby:'#f4c95d',fallback:'#c49aff',possible_alternate:'#ff9f68',blocked:'#ff7b7b',unavailable:'#788b96'},reachPathLabels={active:'Active',active_failover:'Active failover',equal_cost:'Equal cost',standby:'Standby',fallback:'Fallback',possible_alternate:'Possible alternate',blocked:'Blocked',unavailable:'Unavailable'};
const reachPathPalette=['#57d6bf','#73bfff','#f4c95d','#c49aff','#ff9f68','#ff7b7b','#35d0f2','#9ad86a'];
function reachPathOptions() { const result=reachFocus?.result||{},options=result.path_options||[];return options.length?options:[{id:result.active_path_id||'active',role:'active',label:'Selected path',...result}]; }
function reachPathColorAssignments() { const assignments=new Map(),used=new Set(),options=reachPathOptions();for(const option of options){const id=String(option.id||option.label||'path'),seed=[...id].reduce((value,character)=>(value*31+character.charCodeAt(0))>>>0,0);let color=null;for(let offset=0;offset<reachPathPalette.length;offset++){const candidate=reachPathPalette[(seed+offset)%reachPathPalette.length];if(!used.has(candidate)){color=candidate;break;}}if(!color){const hue=seed%360;color=`hsl(${hue} 75% 70%)`;}assignments.set(option.id,color);used.add(color);}return assignments; }
function reachPathColor(option) { return reachPathColorAssignments().get(option?.id)||reachPathColors[option?.role]||'#9eb0b8'; }
function visibleReachPathOptions() { const options=reachPathOptions(),saved=Array.isArray(reachFocus?.visible_path_ids)?new Set(reachFocus.visible_path_ids):null,active=reachFocus?.result?.active_path_id||options[0]?.id,selected=saved??new Set([active].filter(Boolean));return options.filter(item=>selected.has(item.id)); }
function saveReachPathVisibility(ids) { reachFocus.visible_path_ids=[...ids];try{sessionStorage.setItem(reachMapStorageKey,JSON.stringify(reachFocus));}catch(error){} }
function setReachPathVisibility(mode) { const options=reachPathOptions(),active=reachFocus?.result?.active_path_id||options[0]?.id;saveReachPathVisibility(mode==='all'?options.map(item=>item.id):[active].filter(Boolean));renderReachFocusPanel();applyReachFocus(); }
function readReachFocus() { if(!new URLSearchParams(location.search).has('reach-focus'))return;try{const value=JSON.parse(sessionStorage.getItem(reachMapStorageKey)||'null');if([1,2].includes(value?.version)&&value.result?.query){reachFocus=value;const options=reachFocus.result.path_options||[],active=reachFocus.result.active_path_id||options[0]?.id;if(!Array.isArray(reachFocus.visible_path_ids))reachFocus.visible_path_ids=active?[active]:[];reachFocusPendingFit=true;renderReachFocusPanel();return;}}catch(error){}$('reachFocusPanel').hidden=false;$('reachFocusTitle').textContent='Reach path unavailable';$('reachFocusSummary').textContent='Return to Reach and choose Show on Map again.'; }
function renderReachFocusPanel() { const panel=$('reachFocusPanel');if(!reachFocus){panel.hidden=true;return;}const result=reachFocus.result||{},query=result.query||{},service=reachFocus.service||{},source=query.source||reachFocus.source?.name||reachFocus.source?.cidr||'Source',destination=query.effective_destination||query.destination||service.ip||'Destination',protocol=String(query.protocol||service.protocol||'').toUpperCase(),port=query.effective_port||query.port||service.port||'',comparison=reachFocus.comparison||{},proposal=reachFocus.proposal||{},isSimulation=reachFocus.version===2;panel.hidden=false;$('reachFocusTitle').textContent=isSimulation?`${comparison.before||'Unknown'} → ${comparison.after||result.outcome||'Unknown'} · proposed ${String(proposal.action||'change').replaceAll('_',' ')}`:`${result.outcome||'Unknown'} · ${source} → ${destination}`;$('reachFocusSummary').textContent=`${protocol}${port?'/'+port:''} · ${isSimulation?'Temporary proposed-path comparison':'Temporary investigation overlay'}; saved map positions and layouts are unchanged.`;const pathKey=$('reachPathKey'),options=reachPathOptions(),visible=new Set(reachFocus.visible_path_ids||[]);pathKey.replaceChildren();for(const option of options){const label=document.createElement('label'),input=document.createElement('input'),swatch=document.createElement('i'),text=document.createElement('span'),detail=document.createElement('small');label.className=`reach-path-toggle role-${option.role||'active'}`;label.style.setProperty('--path-color',reachPathColor(option));input.type='checkbox';input.checked=visible.has(option.id);text.textContent=reachPathLabels[option.role]||String(option.role||'Path').replaceAll('_',' ');detail.textContent=` · ${option.gateway_slot?option.gateway_slot+' WAN · ':''}${option.label||'candidate path'}`;input.onchange=()=>{const selected=new Set(reachFocus.visible_path_ids||[]);if(input.checked)selected.add(option.id);else selected.delete(option.id);reachFocus.visible_path_ids=[...selected];try{sessionStorage.setItem(reachMapStorageKey,JSON.stringify(reachFocus));}catch(error){}applyReachFocus();};label.append(input,swatch,text,detail);pathKey.append(label);}if(visible.size>1){const shared=document.createElement('span'),swatch=document.createElement('i'),text=document.createElement('span');shared.className='reach-path-shared-key';text.textContent='Shared by selected paths';shared.title='A white dashed segment is part of more than one selected path.';shared.append(swatch,text);pathKey.append(shared);}const evidence=$('reachFocusEvidence');evidence.replaceChildren();const impact=comparison.collateral_impact?.summary,items=[...(isSimulation?[{title:'Compared flow',detail:`${source} → ${destination}`},{title:'Selected path',detail:comparison.path_changed?'Changed in projection':'Unchanged in projection'},...(impact?[{title:'Bounded collateral scope',detail:impact}]:[])]:[]),...(result.path||[]).map(item=>({title:item.label,detail:item.detail||item.kind})),...(result.evidence||[]).map(item=>({title:item.title,detail:item.detail||item.kind}))];for(const item of items){const card=document.createElement('div'),title=document.createElement('strong'),detail=document.createElement('span');title.textContent=item.title||'Evidence';detail.className='meta';detail.textContent=item.detail||'';card.append(title,detail);evidence.append(card);}if(!items.length){const empty=document.createElement('div');empty.textContent='No supporting path objects were retained for this result.';evidence.append(empty);}const caveats=$('reachFocusCaveats');caveats.replaceChildren();if((result.caveats||[]).length){const heading=document.createElement('h3'),list=document.createElement('ul');heading.textContent='Limits and uncertainty';for(const value of result.caveats){const item=document.createElement('li');item.textContent=value;list.append(item);}caveats.append(heading,list);} }
function addReachFocusValue(values,value) { const text=String(value||'').trim();if(text)values.add(text); }
function ipv4InCidr(address,cidr) { const parts=String(address||'').split('.'),[network,prefixText]=String(cidr||'').split('/'),networkParts=network.split('.'),prefix=Number(prefixText);if(parts.length!==4||networkParts.length!==4||!Number.isInteger(prefix)||prefix<0||prefix>32)return false;const octets=parts.map(Number),networkOctets=networkParts.map(Number);if([...octets,...networkOctets].some(value=>!Number.isInteger(value)||value<0||value>255))return false;const numeric=octets.reduce((value,part)=>((value<<8)|part)>>>0,0),networkNumeric=networkOctets.reduce((value,part)=>((value<<8)|part)>>>0,0),mask=prefix===0?0:(0xffffffff<<(32-prefix))>>>0;return (numeric&mask)===(networkNumeric&mask); }
function resolveReachResultNodes(result) { const resolved=new Set(),endpoints=new Set(),query=result.query||{},objects=result.retained_objects||{},endpointAddresses=new Set(),supportAddresses=new Set(),networks=new Set(),labels=new Set(),pathRoutes=new Set((result.path||[]).filter(item=>item.kind==='route').map(item=>String(item.label||''))),selectedRoutes=(objects.selected_path_routes||objects.routes||[]);for(const value of [query.source,query.effective_source,query.destination,query.effective_destination,reachFocus.service?.ip])addReachFocusValue(endpointAddresses,value);for(const value of [reachFocus.source?.cidr,result.source_network?.cidr,result.destination_network?.cidr])addReachFocusValue(networks,value);for(const route of selectedRoutes){addReachFocusValue(supportAddresses,route.device_address);addReachFocusValue(labels,route.device);if(pathRoutes.has(String(route.network||'')))addReachFocusValue(supportAddresses,route.via);}for(const policy of objects.policy||[]){addReachFocusValue(supportAddresses,policy.device_address);addReachFocusValue(labels,policy.device);}for(const nat of objects.nat||[]){addReachFocusValue(supportAddresses,nat.device_address);addReachFocusValue(labels,nat.device);}for(const item of result.path||[]){if(item.kind==='device'||item.kind==='nat')addReachFocusValue(labels,String(item.label||'').replace(/^(DNAT|Masquerade|Source NAT) on /,''));}const byId=new Map(topology.nodes.map(node=>[node.id,node])),endpointSubnetIds=new Set();for(const node of topology.nodes){if(node.kind!=='subnet'||!node.network)continue;if(networks.has(String(node.network))||[...endpointAddresses].some(value=>ipv4InCidr(value,node.network)))endpointSubnetIds.add(node.id);}for(const value of endpointAddresses){if(value.toLowerCase()==='internet')continue;if(byId.has(`ip:${value}`)){resolved.add(`ip:${value}`);endpoints.add(`ip:${value}`);}}for(const value of supportAddresses){if(value.toLowerCase()==='internet')continue;if(byId.has(`ip:${value}`))resolved.add(`ip:${value}`);}for(const value of networks)if(byId.has(`subnet:${value}`))resolved.add(`subnet:${value}`);for(const node of topology.nodes){const nodeAddresses=[node.ip,node.address,node.network,...(node.addresses||[])].filter(Boolean).map(String),endpointMatch=nodeAddresses.some(value=>endpointAddresses.has(value));if(endpointMatch){resolved.add(node.id);endpoints.add(node.id);}if(nodeAddresses.some(value=>supportAddresses.has(value)||networks.has(value))||[node.label,node.hostname].filter(Boolean).some(value=>labels.has(String(value))))resolved.add(node.id);}for(const edge of topology.edges)if(edge.relation==='subnet_membership'&&endpoints.has(edge.source)&&endpointSubnetIds.has(edge.target))resolved.add(edge.target);return {nodes:resolved,endpoints}; }
function addReachFocusColor(id,color) { if(!reachFocusNodeColors.has(id))reachFocusNodeColors.set(id,new Set());reachFocusNodeColors.get(id).add(color); }
function resolveReachFocusNodes() { reachFocusNodeIds.clear();reachFocusPathNodeIds.clear();reachFocusNodeColors.clear();reachFocusEdgeColors.clear();if(!reachFocus||!topology)return;for(const option of visibleReachPathOptions()){const resolved=resolveReachResultNodes(option),color=reachPathColor(option);reachFocusPathNodeIds.set(option.id,{...resolved,color,role:option.role,label:option.label||option.id});for(const id of resolved.nodes){reachFocusNodeIds.add(id);addReachFocusColor(id,color);}} }
function reachPathMatchesEdge(path,source,target,relation,internet) { if(internet&&target==='wan:external')return path.nodes.has(source);if(!path.nodes.has(source)||!path.nodes.has(target))return false;if(relation==='subnet_membership')return path.endpoints.has(source)||path.endpoints.has(target);return true; }
function applyReachFocus() { if(!reachFocus)return;resolveReachFocusNodes();const visible=new Set([...reachFocusNodeIds].filter(id=>currentPositions.has(id))),internet=String(reachFocus.result?.query?.source||reachFocus.source?.name||'').toLowerCase()==='internet';document.querySelectorAll('[data-node]').forEach(item=>{const colors=reachFocusNodeColors.get(item.dataset.node)||new Set(),match=visible.has(item.dataset.node),shared=colors.size>1;item.classList.toggle('reach-focus-match',match);item.classList.toggle('reach-focus-dim',!match);item.classList.toggle('reach-focus-shared',match&&shared);if(match)item.style.setProperty('--reach-focus-color',shared?'var(--text)':[...colors][0]||'#57d6bf');else item.style.removeProperty('--reach-focus-color');if(shared)item.setAttribute('data-reach-shared-paths',String(colors.size));else item.removeAttribute('data-reach-shared-paths');});document.querySelectorAll('[data-group-host]').forEach(item=>item.classList.toggle('reach-focus-host',reachFocusNodeIds.has(item.dataset.groupHost)));document.querySelectorAll('[data-edge-source]').forEach(item=>{const colors=new Set(),labels=[];for(const path of reachFocusPathNodeIds.values()){if(reachPathMatchesEdge(path,item.dataset.edgeSource,item.dataset.edgeTarget,item.dataset.edgeRelation||'',internet)){colors.add(path.color);labels.push(path.label);} }const match=colors.size>0,shared=colors.size>1,color=shared?'var(--text)':[...colors][0]||null;item.classList.toggle('reach-focus-match',match);item.classList.toggle('reach-focus-dim',!match);item.classList.toggle('reach-focus-shared',shared);if(color)item.style.setProperty('--reach-focus-color',color);else item.style.removeProperty('--reach-focus-color');if(shared){item.setAttribute('data-reach-shared-paths',labels.join(' · '));item.setAttribute('aria-label',`Shared by selected paths: ${labels.join(', ')}`);}else{item.removeAttribute('data-reach-shared-paths');item.removeAttribute('aria-label');} });if(reachFocusPendingFit&&visible.size){reachFocusPendingFit=false;requestAnimationFrame(()=>fitBounds(boundsForIds([...visible]),1.25,false));} }
function exitReachFocus() { reachFocus=null;reachFocusPendingFit=false;reachFocusNodeIds.clear();reachFocusPathNodeIds.clear();reachFocusNodeColors.clear();reachFocusEdgeColors.clear();sessionStorage.removeItem(reachMapStorageKey);const url=new URL(location.href);url.searchParams.delete('reach-focus');history.replaceState(null,'',url.pathname+url.search+url.hash);renderReachFocusPanel();renderMap(); }
function matchesMapSearch(node,query){
  if(!query.startsWith('='))return nodeSearch(node).includes(query);
  const scope=$('mapScopeFilter').value,ip=query.slice(1);
  return !!ip&&!!scope&&mapNodeScope(node)===scope&&['host','device','gateway'].includes(node.kind)
    &&[node.ip,...(node.addresses||[])].some(value=>String(value||'').toLowerCase()===ip);
}
function nodeSearch(node) { return [node.label,node.ip,node.network,node.address,mapDisplayScopes.get(node.scope_id),node.scope_label,node.zone,node.platform,node.role_label,...(node.roles||[]),...(node.zone_names||[]),...(node.addresses||[]),node.interface,node.hostname,node.role,node.vendor,node.os,node.os_display,...(node.os_inference?.evidence||[]),...(node.grouped_hosts||[]).flatMap(host=>[host.label,host.ip,host.address,host.hostname,host.os,host.os_display,...(host.os_inference?.evidence||[]),host.mac,...(host.services||[]).flatMap(service=>[service.port,service.protocol,service.service,service.product,service.version])]),...(node.interfaces||[]).flatMap(i=>[i.name,i.zone,i.address,i.mac,i.mac_vendor,i.switching?.mode,i.switching?.access_vlan,i.switching?.port_channel,...(i.addresses||[])]),...(node.services||[]).flatMap(s=>[s.port,s.protocol,s.service,s.product,s.version]),...(node.mac_observations||[]).flatMap(m=>[m.mac,m.vendor,m.protocol,m.interface,m.segment,m.source_label]),...(node.switchport_observations||[]).flatMap(m=>[m.mac,m.interface,m.vlan_id,m.switch_label,m.source_label]),...(node.topology_observations||[]).flatMap(n=>[n.protocol,n.local_interface,n.remote_port,n.neighbor_name,n.management_ip,n.chassis_id,n.platform,n.capabilities]),...(node.mission_special_roles||[]).flatMap(role=>[role.role_label,role.scope_label,role.address,role.device_label,'mission partner identified'])].join(' ').toLowerCase(); }
let mapDisplayScopes=new Map();
function mapScopeNames(){
  const names=new Map();
  function add(id,label){
    if(!id||id==='unresolved'){names.set('unresolved','Unresolved');return}
    if(!names.has(id))names.set(id,'');
    const candidate=String(label||'').trim();
    if(!names.get(id)&&candidate&&candidate!==id&&candidate!=='Legacy scope '+id&&!/^(undefined|null|[0-9a-f]{32}|[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12})$/i.test(candidate))names.set(id,candidate);
  }
  for(const n of topology?.nodes||[]){
    add(n.scope_id,topology.scope_labels?.[n.scope_id]);
    add(n.scope_id,n.scope_label);
  }
  for(const card of manualDevices.values())if(card?.scope)add(card.scope,card.scopeLabel);
  const used=new Set(['all scopes','unresolved']);
  let index=0;
  for(const [id,label] of names){
    if(id==='unresolved')continue;
    const base=label||'Unnamed scope '+(++index);
    let next=base,serial=1;
    while(used.has(next.toLowerCase()))next=base+' ('+(++serial)+')';
    names.set(id,next);used.add(next.toLowerCase());
  }
  return names;
}
function refreshMapScopes() {
  const control=$('mapScopeFilter'),selected=globalThis.NCTViewing?.selected('mapScope')??new URLSearchParams(location.search).get('mapScope'),scopes=mapScopeNames();
  mapDisplayScopes=scopes;
  const options=[...scopes].sort((a,b)=>a[1].localeCompare(b[1])).map(([id,label])=>new Option(label,id));
  control.replaceChildren(new Option('All scopes',''),...options);
  if(selected&&!scopes.has(selected))control.add(new Option('Selected scope unavailable',selected));
  control.value=selected||'';
  globalThis.NCTViewing?.bind(control,selected||'');
  $('mapFileScope').replaceChildren(...Array.from(control.options,o=>new Option(o.text,o.value)));
  $('mapFileScope').value=control.value;
  globalThis.NCTViewing?.show($('mapFileScope'));
  updateMapExportSummary();
}
function mapTopologyForScope() {
  const selected=$('mapScopeFilter').value;
  const base=typeof mapCaptureTopology==='function'?mapCaptureTopology(topology):topology;
  const source=typeof interfaceScopeView==='function'?interfaceScopeView(base,selected):base;
  if(!source||!selected)return source;
  const nodes=source.nodes.filter(node=>(node.scope_id||node.collection_scope_id||'unresolved')===selected||
    node.capture_scope_ids?.includes(selected));
  const ids=new Set(nodes.map(node=>node.id));
  return {nodes,edges:source.edges.filter(edge=>ids.has(edge.source)&&ids.has(edge.target))};
}
function buildGroups(source=mapTopologyForScope()) {
  groupHosts=new Map(); if(!source)return;
  const hosts=new Map(source.nodes.filter(node=>node.kind==='host').map(node=>[node.id,node])),mapped=new Set();
  for(const subnet of source.nodes.filter(node=>node.kind==='subnet')) groupHosts.set(subnet.id,[]);
  for(const edge of source.edges) {
    const host=hosts.get(edge.source),group=groupHosts.get(edge.target);
    if(edge.relation==='subnet_membership'&&host&&group){group.push(host);mapped.add(host.id);}
  }
  for(const host of hosts.values()){
    if(mapped.has(host.id))continue;
    const id=host.scope_id?'group:unmapped:'+host.scope_id:'group:unmapped';
    if(!groupHosts.has(id))groupHosts.set(id,[]);
    groupHosts.get(id).push(host);
  }
}
function collapseTransitSegments(nodes,edges) {
  const nodeIds=new Set(nodes.map(node=>node.id));
  const links=new Set(edges.filter(edge=>edge.relation==='transit_segment'&&nodeIds.has(edge.source)&&nodeIds.has(edge.target)).map(edge=>edge.network));
  const collapsed=new Set(nodes.filter(node=>node.kind==='subnet'&&!Number(node.host_count||0)&&links.has(node.network)).map(node=>node.id));
  return {
    nodes:nodes.filter(node=>!collapsed.has(node.id)),
    edges:edges.filter(edge=>!collapsed.has(edge.source)&&!collapsed.has(edge.target)).map(edge=>
      edge.relation==='transit_segment'?{...edge,hide_label:!showPointToPointTransit}:edge),
  };
}
function edgePairKey(edge) { return [String(edge.source||''),String(edge.target||'')].sort().join('\u0000'); }
function suppressRedundantTransitDecorations(edges) {
  const confirmedPairs=new Set(edges.filter(edge=>edge.relation==='transit_segment').map(edgePairKey)),supportingRelations=new Set(['arp_neighbor','next_hop']);
  return edges.map(edge=>confirmedPairs.has(edgePairKey(edge))&&supportingRelations.has(edge.relation)?{...edge,hide_label:true,suppress_endpoint_labels:true}:edge);
}
function topologyParkingUnitIds() { return new Set((topology?.nodes||[]).filter(node=>node.kind!=='host'&&node.kind!=='interface').map(node=>node.id)); }
function protectLockedLayoutFromNewObjects() { const current=topologyParkingUnitIds();if(!layoutBaselineNodeIds.size){for(const id of current)layoutBaselineNodeIds.add(id);return 0;}if(!protectLockedLayout||!lockedNodeIds.size){layoutBaselineNodeIds.clear();for(const id of current)layoutBaselineNodeIds.add(id);return 0;}let added=0;for(const id of current)if(!layoutBaselineNodeIds.has(id)&&!hiddenNodeIds.has(id)){parkedNodeIds.add(id);added++;}for(const id of current)layoutBaselineNodeIds.add(id);return added; }
function buildView() {
  const source=mapTopologyForScope();
  buildGroups(source); const query=$('search').value.trim().toLowerCase(),hostIds=new Set(source.nodes.filter(node=>node.kind==='host').map(node=>node.id));
  const interfaces=new Map(source.nodes.filter(node=>node.kind==='interface').map(node=>[node.id,node]));
  let nodes=source.nodes.filter(node=>node.kind!=='host'&&node.kind!=='interface').map(node=>{const hosts=(groupHosts.get(node.id)||[]).filter(host=>!hiddenNodeIds.has(host.id)),host_count=hosts.length,infrastructure_count=Number(node.infrastructure_count||0);return{...node,host_count,infrastructure_count,observed_count:host_count+infrastructure_count}});
  for(const [id,hosts] of groupHosts) {
    if(!id.startsWith('group:unmapped'))continue;
    const {scope_id}=hosts[0],scope_label=mapDisplayScopes.get(scope_id),host_count=hosts.filter(host=>!hiddenNodeIds.has(host.id)).length;
    nodes.push({id,kind:'subnet_group',label:scope_label?scope_label+' · Unmapped hosts':'Unmapped hosts',scope_id,scope_label,network:null,host_count,infrastructure_count:0,observed_count:host_count,sources:[]});
  }
  let edges=source.edges.filter(edge=>!hostIds.has(edge.source)&&!hostIds.has(edge.target)&&!interfaces.has(edge.source)&&!interfaces.has(edge.target)).map(edge=>({...edge}));
  for(const [interfaceId,iface] of interfaces) {
    const owner=source.edges.find(edge=>edge.relation==='owns_interface'&&edge.target===interfaceId)?.source||iface.device_id;
    if(!owner)continue;
    const addresses=iface.addresses?.length?iface.addresses:(iface.address?[iface.address]:[]),interfaceLabel=[iface.zone,iface.interface||iface.label,...addresses].filter(Boolean).join(' · ');
    for(const outgoing of source.edges.filter(edge=>edge.source===interfaceId&&(!hostIds.has(edge.target)||edge.relation==='switchport_learning'))) edges.push({...outgoing,id:`collapsed:${outgoing.id}`,source:owner,label:outgoing.relation==='topology_neighbor'||outgoing.relation==='switchport_learning'?outgoing.label:(interfaceLabel||outgoing.label),interface_label:true,source_interface_id:interfaceId,source_interface_address:outgoing.attachment?.address||addresses[0]||null});
  }
  for(const [groupId,hosts] of groupHosts) {
    const presentedHosts=hosts.filter(host=>!hiddenNodeIds.has(host.id)),mode=endpointModes.get(groupId)||'collapsed',sort=endpointSortModes.get(groupId)||defaultEndpointSort,matching=query?presentedHosts.filter(host=>matchesMapSearch(host,query)):presentedHosts,nodeIndex=nodes.findIndex(node=>node.id===groupId);
    if(nodeIndex>=0){const groupedMissionRoles=presentedHosts.flatMap(host=>host.mission_special_roles||[]),showMissionOnGroup=mode==='collapsed'&&!query&&groupedMissionRoles.length>0;nodes[nodeIndex]={...nodes[nodeIndex],endpoint_mode:mode,endpoint_sort:sort,grouped_hosts:mode==='grouped'&&!query.startsWith('=')?matching:[],grouped_match_count:matching.length,mission_partner_identified:showMissionOnGroup,mission_special_roles:showMissionOnGroup?groupedMissionRoles:[]};}
    const visible=mode==='individual'?presentedHosts:((mode==='collapsed'||query.startsWith('='))&&query?matching:[]);
    for(const host of visible) { nodes.push(host); const existing=source.edges.find(edge=>edge.relation==='subnet_membership'&&edge.source===host.id&&edge.target===groupId); if(existing)edges.push({...existing});else if(!host.scope_id)edges.push({id:`edge:${groupId}:${host.id}`,source:groupId,target:host.id,relation:'unmapped_membership',label:'unmapped observation',confidence:'inferred'}); }
  }
  ({nodes,edges}=collapseTransitSegments(nodes,edges));
  edges=suppressRedundantTransitDecorations(edges);
  viewNodes=new Map(nodes.map(node=>[node.id,node]));for(const node of source.nodes)if(node.kind!=='interface'&&!viewNodes.has(node.id))viewNodes.set(node.id,node);for(const hosts of groupHosts.values())for(const host of hosts)if(!viewNodes.has(host.id))viewNodes.set(host.id,host);
  const parentHiddenHosts=new Set();for(const [groupId,hosts] of groupHosts)if(hiddenNodeIds.has(groupId))for(const host of hosts)parentHiddenHosts.add(host.id);const visibleNodes=nodes.filter(node=>!hiddenNodeIds.has(node.id)&&!parentHiddenHosts.has(node.id)),visibleIds=new Set(visibleNodes.map(node=>node.id));return {nodes:visibleNodes,edges:edges.filter(edge=>visibleIds.has(edge.source)&&visibleIds.has(edge.target))};
}
function presentationObjectLabel(node,id) { if(!node)return id;const address=node.ip||node.address||node.network||(node.addresses||[])[0],kind=externalWanGatewayIds.has(node.id)?'External WAN gateway':String(node.kind||'object').replace('_',' ');return [node.label||id,address,kind].filter(Boolean).join(' · '); }
function renderHiddenObjectsList() { const panel=$('hiddenObjectsPanel'),list=$('hiddenObjectsList'),items=[...hiddenNodeIds].map(id=>({id,node:viewNodes.get(id)||topology?.nodes?.find(node=>node.id===id)})).sort((a,b)=>presentationObjectLabel(a.node,a.id).localeCompare(presentationObjectLabel(b.node,b.id),undefined,{numeric:true,sensitivity:'base'}));panel.hidden=!items.length;$('hiddenObjectCount').textContent=`${items.length} hidden`;list.replaceChildren();for(const item of items){const row=document.createElement('div');row.className='hidden-object-row';const label=document.createElement('span');label.textContent=presentationObjectLabel(item.node,item.id);label.title=label.textContent;const button=document.createElement('button');button.className='secondary';button.textContent='Restore';button.onclick=()=>restoreHiddenObjects([item.id]);row.append(label,button);list.append(row);} }
  function isParkingUnit(node) { return Boolean(node&&!node.boundary_only&&node.kind!=='host'&&node.kind!=='interface'); }
  function parkingCategory(node) { if(node.kind==='subnet'||node.kind==='subnet_group')return'Subnets';if(node.kind==='gateway')return'Gateways';const type=networkDeviceType(node);if(type==='router'||type==='firewall')return'Routers & firewalls';if(type==='switch'||type==='wireless')return'Switches & wireless';return'Other infrastructure'; }
function lockedMovement(ids){
  const locked=ids.find(id=>lockedNodeIds.has(id));
  if(!locked)return false;
  const node=viewNodes.get(locked);
  $('notice').textContent='Unlock '+(node?.label||locked)+' before moving this selection. Joined gateways and subnets move together.';
  $('notice').className='warn';$('notice').hidden=false;
  return true;
}
  function relationshipDirection(edge,id) { if(edge.relation==='topology_neighbor'||edge.relation==='transit_segment')return'peer';if(edge.relation==='next_hop')return edge.source===id?'upstream':'downstream';if(edge.relation==='subnet_membership')return edge.source===id?'downstream':'upstream';if(edge.relation==='directly_connected')return edge.source===id?'downstream':'upstream';return edge.source===id?'downstream':'upstream'; }
  function dependencyEntries(view,id) { const byId=new Map(view.nodes.map(node=>[node.id,node])),entries=new Map(),priority={upstream:3,peer:2,downstream:1};for(const edge of view.edges){if(edge.source!==id&&edge.target!==id)continue;const otherId=edge.source===id?edge.target:edge.source,node=byId.get(otherId);if(!isParkingUnit(node))continue;const direction=relationshipDirection(edge,id),candidate={id:otherId,node,direction,relation:edge.label||String(edge.relation||'connection').replaceAll('_',' '),parked:parkedNodeIds.has(otherId)},current=entries.get(otherId);if(!current||priority[direction]>priority[current.direction])entries.set(otherId,candidate);}return[...entries.values()]; }
  function appendParkingCard(parent,node,status,relation='') { const card=document.createElement('div');card.className='parking-card';const title=document.createElement('strong'),detail=document.createElement('small'),button=document.createElement('button');title.textContent=node.label||node.ip||node.network||node.id;title.title=presentationObjectLabel(node,node.id);detail.textContent=[relation,status?`↑ ${status.upstream} · ↓ ${status.downstream} · ↔ ${status.peer}`:''].filter(Boolean).join(' · ');button.className='secondary';button.textContent='Place';button.onclick=()=>placeMapObjects([node.id]);card.append(title,detail,button);parent.append(card); }
  function renderParkingLot(view=parkingView) { if(!view)return;parkingView=view;const units=view.nodes.filter(isParkingUnit),unitIds=new Set(units.map(node=>node.id));for(const id of [...parkedNodeIds])if(!unitIds.has(id))parkedNodeIds.delete(id);parkingLinkCounts=new Map();for(const node of units){const entries=dependencyEntries(view,node.id),counts={upstream:0,downstream:0,peer:0,waiting:0,active:0};for(const entry of entries){counts[entry.direction]++;if(entry.parked)counts.waiting++;else counts.active++;}parkingLinkCounts.set(node.id,counts);}const parked=units.filter(node=>parkedNodeIds.has(node.id)).sort((a,b)=>presentationObjectLabel(a,a.id).localeCompare(presentationObjectLabel(b,b.id),undefined,{numeric:true,sensitivity:'base'})),placed=units.length-parked.length;$('parkingSummary').textContent=`${parked.length} parked · ${placed} placed`;$('toggleEditMode').textContent=editMode?'Exit edit mode':parked.length?`Edit map · ${parked.length} parked`:'Enter edit mode';$('toggleEditMode').setAttribute('aria-pressed',String(editMode));document.body.classList.toggle('map-editing',editMode);const queue=$('connectionQueue');queue.replaceChildren();const focus=viewNodes.get(parkingFocusId),waiting=focus?dependencyEntries(view,focus.id).filter(entry=>entry.parked):[];if(waiting.length){const heading=document.createElement('h3');heading.textContent=`Connection queue for ${focus.label||focus.ip||focus.id}`;heading.style.margin='4px 0 7px';queue.append(heading);const groups=document.createElement('div');groups.className='parking-groups';for(const direction of ['upstream','downstream','peer']){const items=waiting.filter(item=>item.direction===direction);if(!items.length)continue;const section=document.createElement('section'),label=document.createElement('h3'),stack=document.createElement('div');section.className='parking-group';label.textContent=direction==='peer'?'Peer / adjacent':direction;stack.className='parking-stack';for(const item of items)appendParkingCard(stack,item.node,parkingLinkCounts.get(item.id),item.relation);section.append(label,stack);groups.append(section);}queue.append(groups);}const container=$('parkingGroups');container.replaceChildren();const categories=['Routers & firewalls','Gateways','Switches & wireless','Subnets','Other infrastructure'];for(const category of categories){const items=parked.filter(node=>parkingCategory(node)===category);if(!items.length)continue;const section=document.createElement('section'),heading=document.createElement('h3'),stack=document.createElement('div');section.className='parking-group';heading.textContent=`${category} · ${items.length}`;stack.className='parking-stack';for(const node of items)appendParkingCard(stack,node,parkingLinkCounts.get(node.id));section.append(heading,stack);container.append(section);}if(!parked.length){const empty=document.createElement('div');empty.className='parking-empty';empty.textContent='No infrastructure or subnet objects are parked.';container.append(empty);}$('placeAllParked').disabled=!parked.length; }
  function stagedMapView(view) { const parentParkedHosts=new Set();for(const [groupId,hosts] of groupHosts)if(parkedNodeIds.has(groupId))for(const host of hosts)parentParkedHosts.add(host.id);const nodes=view.nodes.filter(node=>!parkedNodeIds.has(node.id)&&!parentParkedHosts.has(node.id)),ids=new Set(nodes.map(node=>node.id));return{nodes,edges:view.edges.filter(edge=>ids.has(edge.source)&&ids.has(edge.target))}; }
  function setEditMode(enabled) { editMode=Boolean(enabled);if(!editMode){selectedEdgeId=null;selectedAnnotationId=null;if(lassoMode)setLassoMode(false);}renderMap(); }
function parkMapObjects(ids) { const targets=expandGatewayCompanions(ids).filter(id=>viewNodes.has(id)&&isParkingUnit(viewNodes.get(id)));if(!targets.length||lockedMovement(targets))return;const before=capturePresentation();for(const id of targets){parkedNodeIds.add(id);selectedNodeIds.delete(id);}if(targets.includes(selectedId)){selectedId=null;emptyDetails();}parkingFocusId=null;renderMap();commitHistorySnapshot(before,targets.length===1?'park object':`park ${targets.length} objects`); }
function placeMapObjects(ids) { const targets=expandGatewayCompanions(ids).filter(id=>parkedNodeIds.has(id));if(!targets.length)return;const before=capturePresentation(),canvas=$('mapCanvas'),centerX=(canvas.scrollLeft-(canvas.mapInsetX||0)+canvas.clientWidth/2)/Math.max(zoomLevel,.01),centerY=(canvas.scrollTop-(canvas.mapInsetY||0)+canvas.clientHeight/2)/Math.max(zoomLevel,.01);targets.forEach((id,index)=>{parkedNodeIds.delete(id);if(lockedNodeIds.has(id))return;const node=viewNodes.get(id),size=node?nodeDimensions(node):{w:250,h:68};manualPositions.set(id,{x:Math.max(10,centerX-size.w/2+(index%2)*24),y:Math.max(mapTopInset,centerY-size.h/2+Math.floor(index/2)*24)});});parkingFocusId=targets[0];renderMap();if(currentPositions.has(targets[0]))selectMapNode(targets[0],false);commitHistorySnapshot(before,targets.length===1?'place object':`place ${targets.length} objects`); }
  function startBlankMap() { const before=capturePresentation(),view=buildView();parkedNodeIds.clear();for(const node of view.nodes)if(isParkingUnit(node))parkedNodeIds.add(node.id);for(const [id,hosts] of groupHosts)if(hosts.length){endpointStyles.set(id,'grouped');endpointModes.set(id,'grouped');}selectedNodeIds.clear();selectedId=null;parkingFocusId=null;emptyDetails();renderMap();commitHistorySnapshot(before,'start blank map'); }
function positionLocked(id){
  return lockedNodeIds.has(id)||(gatewayGrouping==='joined'&&lockedNodeIds.has(gatewayCompanions.get(id)));
}
function parkAllUnlockedObjects() { const view=parkingView||buildView(),targets=view.nodes.filter(node=>isParkingUnit(node)&&!positionLocked(node.id)&&!parkedNodeIds.has(node.id)).map(node=>node.id);if(!targets.length){$('notice').textContent='There are no unlocked map objects to park.';$('notice').className='good';return;}const before=capturePresentation();for(const id of targets){parkedNodeIds.add(id);selectedNodeIds.delete(id);}if(targets.includes(selectedId)){selectedId=null;emptyDetails();}parkingFocusId=null;protectLockedLayout=lockedNodeIds.size>0;renderMap();commitHistorySnapshot(before,`park ${targets.length} unlocked objects`);$('notice').textContent=`Moved ${targets.length} unlocked object${targets.length===1?'':'s'} to the parking lot. Locked objects stayed in place.`;$('notice').className='good'; }
  function placeAllParkedObjects() { if(!parkedNodeIds.size)return;const before=capturePresentation();parkedNodeIds.clear();parkingFocusId=null;renderMap();requestAnimationFrame(fitMap);commitHistorySnapshot(before,'place all parked objects'); }
function deviceAddressLines(node) { const rows=[],represented=new Set();for(const iface of node.interfaces||[]){const addresses=iface.addresses?.length?iface.addresses:(iface.address?[iface.address]:[]),identity=iface.zone||iface.name;if(addresses.length){for(const address of addresses){const value=String(address),ip=value.split('/')[0];if(represented.has(ip))continue;represented.add(ip);rows.push([identity,value,iface.mac].filter(Boolean).join(' · '));}}else if(iface.mac)rows.push([identity,iface.mac].filter(Boolean).join(' · '));}for(const address of [node.ip,...(node.addresses||[])]){if(!address)continue;const value=String(address),ip=value.split('/')[0];if(represented.has(ip))continue;represented.add(ip);rows.push(value);}return rows;}
function hostIp(host) { return String(host.ip||host.address||host.label||''); }
function ipSortKey(host) { const parts=hostIp(host).split('.').map(value=>Number(value));return parts.length===4&&parts.every(Number.isFinite)?parts.reduce((total,value)=>total*256+value,0):Number.MAX_SAFE_INTEGER; }
function displayOs(host) { return host.os_display||host.os||'Unknown OS'; }
function osInferenceTitle(host) { const correction=host.analyst_os_override,inference=host.os_inference,review=host.os_inference_review?.current?host.os_inference_review:null;if(correction)return`Analyst-confirmed OS: ${correction.os_name} · Scanner evidence: ${host.scanner_os||host.os||'Unknown'} · ${correction.analyst||'Analyst'}: ${correction.reason||'reason retained'}`;if(!inference)return`Operating system: ${displayOs(host)}`;const evidence=(inference.evidence||[]).join(' · ');return`Inferred OS: ${inference.family} · ${inference.confidence||'unspecified'} confidence${evidence?' · '+evidence:''}${review?' · Review: '+review.status+' by '+review.analyst:''}`; }
function osIdentityHtml(host) { const correction=host.analyst_os_override,inference=host.os_inference,review=host.os_inference_review?.current?host.os_inference_review:null;if(correction)return`<strong style="color:var(--good)" title="${esc(osInferenceTitle(host))}">${esc(correction.os_name)} <span class="badge">analyst confirmed</span><span class="os-inference-evidence">Scanner: ${esc(host.scanner_os||host.os||'Unknown')}${host.os_disagreement?' · scanner disagreement':''}</span></strong>`;if(!inference)return`<strong>${esc(displayOs(host)||'—')}</strong>`;const evidence=(inference.evidence||[]).join(' · '),title=osInferenceTitle(host),shown=review?.status==='dismissed'?'Unclassified':inference.family||displayOs(host);return`<strong class="os-inference" title="${esc(title)}">${esc(shown)} <span class="badge">inferred</span>${review?` <span class="badge">${esc(review.status)}</span>`:''}<span class="os-inference-evidence">${esc(inference.confidence||'unspecified')} confidence${evidence?' · '+esc(evidence):''}</span></strong>`; }
function endpointSectionKey(host,sort) { if(sort==='os')return displayOs(host);if(sort==='hostname'){const name=String(host.hostname||'').trim();return name?(name[0]||'#').toUpperCase():'No hostname';}return 'IP addresses'; }
function endpointRowLabel(host,sort) { const ip=hostIp(host)||'No IP',hostname=host.hostname||'No hostname',os=displayOs(host);if(sort==='hostname')return `${hostname} · ${ip} · ${short(os,18)}`;if(sort==='os')return `${ip} · ${short(hostname,20)} · ${short(os,18)}`;return `${ip} · ${short(hostname,22)} · ${short(os,16)}`; }
function endpointOsFamily(host) { const value=String(displayOs(host)).trim().toLowerCase();if(!value||value==='unknown'||value==='unknown os')return 'unknown';if(value.includes('windows')||value.includes('microsoft'))return 'windows';if(/linux|ubuntu|debian|fedora|red hat|rhel|centos|suse|alpine|unix/.test(value))return 'linux';if(/macos|mac os|darwin|apple/.test(value))return 'macos';if(/cisco|junos|fortios|fortigate|pan-os|router|switch|firewall|network appliance/.test(value))return 'network';return 'other'; }
function networkDeviceType(node) { if(externalWanGatewayIds.has(node.id))return'router';if(node.roles?.includes(node.role)&&['router','firewall','switch'].includes(node.role))return node.role;const value=[node.role,node.platform,node.vendor,node.os,node.label,...(node.topology_observations||[]).map(item=>item.capabilities)].filter(Boolean).join(' ').toLowerCase();if(/firewall|security gateway|fortigate|fortios|pan-os|palo alto|checkpoint|check point|pfsense|opnsense|\basa\b|\bsrx\b/.test(value))return'firewall';if(/access point|wireless|wi-fi|wifi|\bwlan\b|\bwap\b/.test(value))return'wireless';if(/switch|bridge|catalyst/.test(value))return'switch';if(/router|routing|vyos|ios[ -]?xr|junos/.test(value)||node.kind==='gateway')return'router';return'unknown'; }
function networkDeviceVendor(node) { const value=[node.vendor,node.platform,node.os,node.label,...(node.topology_observations||[]).flatMap(item=>[item.platform,item.neighbor_name])].filter(Boolean).join(' ').toLowerCase();if(/cisco|catalyst|ios[ -]?xr|\bios\b/.test(value))return'cisco';if(/juniper|junos/.test(value))return'juniper';if(/fortinet|fortigate|fortios/.test(value))return'fortinet';if(/palo alto|pan-os|panorama/.test(value))return'paloalto';if(/vmware|esxi|vsphere/.test(value))return'vmware';if(/vyos/.test(value))return'vyos';if(/pfsense/.test(value))return'pfsense';return'other'; }
function networkDeviceEvidence(node) { const sourceKinds=new Set((node.sources||[]).map(source=>source.kind));return sourceKinds.has('device_configuration')||sourceKinds.has('configuration_output')?'confirmed':'inferred'; }
function networkDeviceEvidenceLabel(node) { return networkDeviceEvidence(node)==='confirmed'?'Confirmed from collected device configuration':'Inferred from scan or topology evidence'; }
function appendDeviceSymbol(group,node) { const type=networkDeviceType(node),symbol=svgEl('g',{class:`device-symbol symbol-${type}`,transform:'translate(8 8)','aria-hidden':'true'}),tip=svgEl('title');tip.textContent=`${type==='unknown'?'Network device':type[0].toUpperCase()+type.slice(1)} · ${networkDeviceEvidenceLabel(node)}`;symbol.append(tip);if(type==='router'){symbol.append(svgEl('circle',{cx:15,cy:15,r:13}),svgEl('path',{d:'M7 15h16M15 7v16M7 15l3-2M7 15l3 2M23 15l-3-2M23 15l-3 2M15 7l-2 3M15 7l2 3M15 23l-2-3M15 23l2-3'}));}else if(type==='firewall'){symbol.append(svgEl('rect',{x:1,y:4,width:28,height:22,rx:2}),svgEl('path',{d:'M1 11h28M1 19h28M9 4v7M20 4v7M6 11v8M16 11v8M24 11v8M10 19v7M21 19v7'}));}else if(type==='switch'){symbol.append(svgEl('path',{d:'M2 7h26v18H2zM7 12h3M14 12h3M21 12h3M7 20h3M14 20h3M21 20h3'}));}else if(type==='wireless'){symbol.append(svgEl('circle',{cx:15,cy:23,r:2.5,class:'symbol-fill'}),svgEl('path',{d:'M9 18q6-7 12 0M5 14q10-12 20 0M15 23v5'}));}else{symbol.append(svgEl('polygon',{points:'15,2 27,9 27,22 15,29 3,22 3,9'}),svgEl('circle',{cx:15,cy:15,r:2.5,class:'symbol-fill'}));}group.append(symbol); }
function overlayOsFamily(node) { const hosts=groupHosts.get(node.id)||node.grouped_hosts||[];if(hosts.length){const families=new Set(hosts.map(endpointOsFamily));return families.size>1?'mixed':[...families][0];}return endpointOsFamily(node); }
function overlayServiceCount(node) { const hosts=groupHosts.get(node.id)||node.grouped_hosts||[];return (node.services||[]).length+hosts.reduce((total,host)=>total+(host.services||[]).length,0); }
function overlayClass(node) { if(overlayMode==='os')return` overlay-os-${overlayOsFamily(node)}`;if(overlayMode==='exposure'){const count=overlayServiceCount(node);return` overlay-exposure-${count>=6?'dense':count>=2?'moderate':'limited'}`;}if(overlayMode==='gaps'){const hosts=groupHosts.get(node.id)||[],conflict=Boolean(node.mac_conflict)||hosts.some(host=>host.mac_conflict),unknown=node.kind==='host'?(!node.os||!node.mac):hosts.length?hosts.some(host=>!host.os||!host.mac):!(node.sources||[]).length;return` overlay-gap-${conflict?'conflict':unknown?'unknown':'complete'}`;}return''; }
function updateOverlayLegend() { const labels={none:'No analytical overlay',os:'OS: blue Windows · green Linux · purple macOS · orange network · white mixed',exposure:'Services: green 0–1 · amber 2–5 · red 6+',gaps:'Identity: green complete · amber missing OS/MAC/evidence · red conflict',scopes:'Scope color = reviewed · gray = infrastructure · amber dashed = check scope',speed:'Port speeds shown at the reporting end of each connection',capture:'S marks a device with reviewed capture feeds'};$('overlayLegend').textContent=labels[overlayMode]||labels.none; }
function groupedEndpointSections(node) { const sort=node.endpoint_sort||'ip',hosts=[...(node.grouped_hosts||[])],compareIp=(a,b)=>ipSortKey(a)-ipSortKey(b)||hostIp(a).localeCompare(hostIp(b),undefined,{numeric:true,sensitivity:'base'});hosts.sort((a,b)=>sort==='ip'?compareIp(a,b):sort==='hostname'?String(a.hostname||'').localeCompare(String(b.hostname||''))||compareIp(a,b):String(a.os||'Unknown OS').localeCompare(String(b.os||'Unknown OS'))||compareIp(a,b));const grouped=new Map();for(const host of hosts){const key=endpointSectionKey(host,sort);if(!grouped.has(key))grouped.set(key,[]);grouped.get(key).push(host);}const showHeadings=sort!=='ip'&&grouped.size>1;return [...grouped].map(([label,items])=>({label,total:items.length,hosts:items,showHeading:showHeadings})); }
{EXPANSION_SCRIPT}
function nodeDimensions(node) { const isEndpointGroup=(node.kind==='subnet'||node.kind==='subnet_group')&&Number(node.host_count||0)>0;if(isEndpointGroup)return{w:304,h:86,addressLines:[]};if(node.id===externalWanGatewayId&&wanGatewayPresentation==='portal')return{w:238,h:238,addressLines:deviceAddressLines(node),circular:true};if(node.kind!=='device'&&node.kind!=='gateway'&&!externalWanGatewayIds.has(node.id))return{w:node.kind==='host'?190:210,h:56,addressLines:[]};return{w:250,h:68,addressLines:deviceAddressLines(node)}; }
function wanGatewayIdsForView(view) { const visible=new Set(view.nodes.map(node=>node.id)),shared=externalWanGateways.map(item=>item.node_id).filter(id=>visible.has(id));if(shared.length)return shared.slice(0,2);if(wanAnchor?.nodeId&&visible.has(wanAnchor.nodeId))return[wanAnchor.nodeId];return[]; }
function layoutGraph(view) { const ordered=[...view.nodes].sort((a,b)=>`${a.kind}:${a.label}`.localeCompare(`${b.kind}:${b.label}`)||a.id.localeCompare(b.id)),nodeById=new Map(ordered.map(node=>[node.id,node])),neighbors=new Map(ordered.map(node=>[node.id,[]])),edges=view.edges.filter(edge=>nodeById.has(edge.source)&&nodeById.has(edge.target));for(const edge of edges){neighbors.get(edge.source).push(edge.target);neighbors.get(edge.target).push(edge.source);}for(const values of neighbors.values())values.sort((a,b)=>String(nodeById.get(a)?.label||a).localeCompare(String(nodeById.get(b)?.label||b))||a.localeCompare(b));return{ordered,neighbors}; }
// Center each branch on its actual parent. A spanning forest assigns seats
// only. All the original links, including alternate paths, are still drawn.
function spiderCenters(nodes,edges,sizes,anchors=[],top=false){
  const points=new Map(),adj=new Map(nodes.map(n=>[n.id,new Set()]));
  for(const {source:a,target:b} of edges){
    if(a===b||!adj.has(a)||!adj.has(b))continue;
    adj.get(a).add(b);adj.get(b).add(a);
  }
  const priority=new Map(nodes.map(n=>[n.id,n.kind==='device'||n.kind==='gateway'?2:n.kind==='host'?0:1]));
  const rank=(a,b)=>priority.get(b)-priority.get(a)||adj.get(b).size-adj.get(a).size||String(a).localeCompare(String(b));
  const connected=[...adj.keys()].filter(id=>adj.get(id).size).sort(rank);
  const roots=anchors.filter(id=>adj.has(id));
  const pi=Math.PI;
  let right=-Infinity;
  function put(id,x,y,direction){
    const {w,h}=sizes.get(id);
    points.set(id,{x,y,w,h,direction});
    right=Math.max(right,x+w/2);
  }
  function grow(seed){
    const queue=[...seed];
    for(let i=0;i<queue.length;i++){
      const parent=points.get(queue[i]);
      const children=[...adj.get(queue[i])].filter(id=>!points.has(id)).sort(rank);
      const full=parent.direction==null;
      // Give the busiest child the middle of the outgoing fan.
      if(!children.length)continue;
      const count=children.length,step=full?2*pi/count:Math.min(pi/2,pi/Math.max(1,count-1));
      const angles=children.map((_,j)=>full?(count===1?pi/2:j*step-pi/2):(j-(count-1)/2)*step);
      if(!full)angles.sort((a,b)=>Math.abs(a)-Math.abs(b));
      for(const [j,id] of children.entries()){
        const {w,h}=sizes.get(id);
        const aim=(parent.direction??0)+angles[j];
        // Try nearby bearings before moving farther from this parent.
        const start=Math.floor(Math.sqrt(1+j/5))-1;
        outer:for(let ring=start;ring<=start+8;ring++){
          for(const turn of [0,1,-1,2,-2,3,-3,4,-4]){
            const angle=aim+turn*pi/12;
            const x=parent.x+Math.cos(angle)*((parent.w+w)/2+178+ring*(w+100));
            const y=parent.y+Math.sin(angle)*((parent.h+h)/2+146+ring*(h+105));
            if(top&&y<0)continue;
            let free=true;
            for(const p of points.values()){
              if(Math.abs(p.x-x)<(p.w+w)/2+62&&Math.abs(p.y-y)<(p.h+h)/2+62){free=false;break}
            }
            if(free){put(id,x,y,angle);queue.push(id);break outer}
          }
        }
        if(!points.has(id)){put(id,right+w/2+100,parent.y,0);queue.push(id)}
      }
    }
  }
  if(roots.length){
    roots.forEach((id,i)=>put(id,roots.length===2?(i?212:-212):0,0,top?pi/2:null));
    grow(roots);
  }
  for(const id of connected)if(!points.has(id)){
    put(id,points.size?right+sizes.get(id).w/2+210:0,0,points.size?0:null);
    grow([id]);
  }
  // Keep isolated objects in a compact area separate from connected branches.
  const loose=nodes.filter(n=>!points.has(n.id));
  const cols=Math.ceil(Math.sqrt(loose.length));
  let x0=points.size?right+180:0,x=x0,y=0,row=0;
  loose.forEach(({id},i)=>{
    const {w,h}=sizes.get(id);
    if(i&&i%cols===0){y+=row+70;x=x0;row=0}
    put(id,x+w/2,y+h/2,0);x+=w+80;row=Math.max(row,h);
  });
  return points;
}
function webLayout(view,width,height) {
  const positions=new Map(),sizes=new Map(view.nodes.map(n=>[n.id,nodeDimensions(n)]));
  const gateways=wanGatewayIdsForView(view),topAnchored=wanGatewayPresentation==='top'&&gateways.length>0;
  const centers=spiderCenters(view.nodes,view.edges,sizes,gateways,topAnchored);
  for(const [id,{x,y,w,h}] of centers)positions.set(id,{...sizes.get(id),x:x-w/2,y:y-h/2});
  const points=[...positions.values()];
  const cx=Math.max(width/2,30-Math.min(...points.map(p=>p.x)));
  const cy=Math.max(topAnchored?0:height/2,mapTopInset+24-Math.min(...points.map(p=>p.y)));
  for(const point of points){point.x+=cx;point.y+=cy}
  return applyManualLayoutPositions(positions);
}
function applyManualLayoutPositions(positions) {
  // Stored positions are board coordinates. Grow the board around them in arrangeMapBoxes.
  for(const [id,point] of positions){
    const manual=manualPositions.get(id);
    if(manual){point.x=manual.x;point.y=manual.y}
  }
  return positions;
}
function gridLayout(view,width,height) { const ordered=[...view.nodes].sort((a,b)=>`${a.kind}:${a.label}`.localeCompare(`${b.kind}:${b.label}`)),columns=Math.max(1,Math.ceil(Math.sqrt(ordered.length*width/Math.max(height,1)))),cellWidth=Math.max(250,width/columns),rows=Math.max(1,Math.ceil(ordered.length/columns)),cellHeight=Math.max(130,height/rows),positions=new Map();ordered.forEach((node,index)=>{const size=nodeDimensions(node),column=index%columns,row=Math.floor(index/columns);positions.set(node.id,{x:Math.max(10,column*cellWidth+(cellWidth-size.w)/2),y:Math.max(mapTopInset,row*cellHeight+(cellHeight-size.h)/2),...size,vx:0,vy:0});});return applyManualLayoutPositions(positions); }
function hierarchyLayout(view,width,height) {
  const {ordered,neighbors}=layoutGraph(view),positions=new Map();
  if(!ordered.length)return positions;
  const gateways=new Set(wanGatewayIdsForView(view)),levels=[[],[],[],[]];
  const sizes=new Map(ordered.map(node=>[node.id,nodeDimensions(node)]));
  for(const node of ordered){
    const tier=gateways.has(node.id)||node.kind==='gateway'?0:
      node.kind==='host'?3:['subnet','subnet_group'].includes(node.kind)?2:1;
    levels[tier].push(node.id);
  }
  // Give each object one placement parent in the closest higher tier.
  // This only orders boxes. All observed edges, including ties, stay intact.
  const depth=new Map(),children=new Map(),roots=[],loose=[];
  levels.forEach((tier,i)=>tier.forEach(id=>{
    depth.set(id,i);children.set(id,[]);
  }));
  for(const tier of levels)for(const id of tier){
    let parent,best=-1;
    for(const other of neighbors.get(id)){
      const level=depth.get(other);
      if(level<depth.get(id)&&level>best){best=level;parent=other}
    }
    if(best>=0)children.get(parent).push(id);
    else if(neighbors.get(id).length)roots.push(id);
    else loose.push(id);
  }
  // Reserve the full width of each descendant branch before positioning
  // its parent. Wider gutters distinguish cousins from siblings.
  const spans=new Map(),gaps=[176,144,108,72];
  function rowWidth(ids){
    return ids.reduce((sum,id,i)=>sum+spans.get(id)+(i?gaps[depth.get(id)]:0),0);
  }
  for(let i=levels.length-1;i>=0;i--)for(const id of levels[i]){
    spans.set(id,Math.max(sizes.get(id).w,rowWidth(children.get(id))));
  }
  const heights=levels.map(ids=>ids.reduce((h,id)=>neighbors.get(id).length?Math.max(h,sizes.get(id).h):h,0));
  const gapY=152,centers=[];
  let total=0;
  for(const h of heights){
    if(total&&h)total+=gapY;
    centers.push(total+h/2);total+=h;
  }
  function place(ids,left,top){
    for(const [i,id] of ids.entries()){
      const level=depth.get(id),size=sizes.get(id),kids=children.get(id);
      if(i)left+=gaps[level];
      const center=left+spans.get(id)/2;
      positions.set(id,{...size,x:center-size.w/2,y:top+centers[level]-size.h/2});
      if(kids.length)place(kids,center-rowWidth(kids)/2,top);
      left+=spans.get(id);
    }
  }
  // Wrap whole trees only. Keep small sets of connected roots side by side.
  const rows=[];
  let used=0;
  for(const id of roots){
    const span=spans.get(id),gap=gaps[depth.get(id)];
    if(!rows.length||(roots.length>4&&used+gap+span>width-48)){
      rows.push([]);used=0;
    }
    rows.at(-1).push(id);used+=(used?gap:0)+span;
  }
  const span=rows.reduce((w,ids)=>Math.max(w,rowWidth(ids)),0);
  const start=Math.max(24,(width-span)/2);
  const top=Math.max(mapTopInset+20,(height-total)/2);
  rows.forEach((ids,i)=>place(ids,start+(span-rowWidth(ids))/2,top+i*(total+gapY)));
  // Isolated objects have no branch. Keep them together beside the tree.
  const side=roots.length?start+span+220:24;
  const cols=Math.ceil(Math.sqrt(loose.length));
  let x=side,y=top,row=0;
  loose.forEach((id,i)=>{
    if(i&&i%cols===0){x=side;y+=row+72;row=0}
    const size=sizes.get(id);
    positions.set(id,{...size,x,y});x+=size.w+72;row=Math.max(row,size.h);
  });
  return applyManualLayoutPositions(positions);
}
function layoutForView(view,width,height) {
  if(view.nodes.every(node=>manualPositions.has(node.id))){
    return new Map(view.nodes.map(node=>{
      const {x,y}=manualPositions.get(node.id);
      return [node.id,{...nodeDimensions(node),x,y}];
    }));
  }
  return layoutMode==='grid'?gridLayout(view,width,height):layoutMode==='hierarchy'?hierarchyLayout(view,width,height):webLayout(view,width,height); }
function applyGatewayCompoundLayout(view,positions) {
  gatewayCompanions=new Map();
  const groups=[];
  if(gatewayGrouping!=='joined')return groups;
  const nodes=new Map(view.nodes.map(node=>[node.id,node])),claimed=new Set();
  const memberships=view.edges.filter(edge=>edge.relation==='subnet_membership');
  memberships.sort((a,b)=>a.source.localeCompare(b.source)||a.target.localeCompare(b.target));
  for(const edge of memberships){
    const gateway=nodes.get(edge.source),subnet=nodes.get(edge.target);
    if(gateway?.kind!=='gateway'||subnet?.kind!=='subnet'||externalWanGatewayIds.has(gateway.id))continue;
    // One companion per box. Other gateways keep their own visible membership edges.
    if(claimed.has(gateway.id)||claimed.has(subnet.id))continue;
    claimed.add(gateway.id);claimed.add(subnet.id);
    const g=positions.get(gateway.id),s=positions.get(subnet.id);
    // Use the same pair for dragging and parking, including when both are off the board.
    if(!g||!s){
      if(!g&&!s){gatewayCompanions.set(gateway.id,subnet.id);gatewayCompanions.set(subnet.id,gateway.id)}
      continue;
    }
    const gap=8,offsetX=(s.w-g.w)/2,offsetY=s.h+gap;
    const holdGateway=lockedNodeIds.has(gateway.id)||(manualPositions.has(gateway.id)&&!manualPositions.has(subnet.id));
    const x=holdGateway?g.x-offsetX:s.x,y=holdGateway?g.y-offsetY:s.y;
    // Never push a lock inward from the edge or override a second lock to form a pair.
    if(holdGateway&&(x<10||y<mapTopInset))continue;
    if(holdGateway&&lockedNodeIds.has(subnet.id)&&(Math.abs(x-s.x)>.001||Math.abs(y-s.y)>.001))continue;
    if(!holdGateway&&x+offsetX<10&&manualPositions.has(subnet.id))continue;
    s.x=Math.max(10,10-offsetX,x);s.y=y;
    if(!holdGateway){g.x=s.x+offsetX;g.y=s.y+offsetY}
    gatewayCompanions.set(gateway.id,subnet.id);gatewayCompanions.set(subnet.id,gateway.id);
    groups.push({gatewayId:gateway.id,subnetId:subnet.id});
  }
  return groups;
}
// Resolve collisions after grouping, when the actual card sizes and fixed positions are known.
// Search along the nearest free row. Grow the board instead of clamping a row back onto another.
function arrangeMapBoxes(view,positions,groups,width,height,cards) {
  const paired=new Map(groups.map(group=>[group.subnetId,group.gatewayId]));
  const gateways=new Set(paired.values()),units=[],owners=new Map();
  const fixed=[...cards];
  for(const [id,box] of positions){
    if(gateways.has(id))continue;
    const companion=paired.get(id),ids=companion?[id,companion]:[id];
    const second=positions.get(companion)||box;
    const unit={id,ids,x:Math.min(box.x,second.x),y:box.y,w:Math.max(box.w,second.w),
      h:second.y+second.h-box.y,neighbors:new Set()};
    for(const member of ids)owners.set(member,unit);
    if(ids.some(key=>manualPositions.has(key)||lockedNodeIds.has(key)))fixed.push(unit);
    else units.push(unit);
  }
  for(const edge of view.edges){
    const a=owners.get(edge.source),b=owners.get(edge.target);
    if(a&&b&&a!==b){a.neighbors.add(b);b.neighbors.add(a)}
  }
  const gapX=52,gapY=50;
  const roots=new Set(wanGatewayIdsForView(view));
  if(layoutMode==='web')units.sort((a,b)=>Number(roots.has(b.id))-Number(roots.has(a.id))||b.neighbors.size-a.neighbors.size);
  let right=width,bottom=height;
  function reserve(box){
    right=Math.max(right,Math.ceil(box.x+box.w+24));
    bottom=Math.max(bottom,Math.ceil(box.y+box.h+32));
  }
  fixed.forEach(reserve);
  for(const unit of units){
    const x0=unit.x,y0=unit.y;
    const limit=Math.max(width-20-unit.w,x0);
    let x=x0,y=y0;
    for(;;){
      let left=x0,rightward=x0,nextRow=Infinity;
      const row=fixed.filter(b=>y<b.y+b.h+gapY&&y+unit.h+gapY>b.y);
      for(const b of row)nextRow=Math.min(nextRow,b.y+b.h+gapY);
      const overlaps=(a,b)=>a<b.x+b.w+gapX&&a+unit.w+gapX>b.x;
      if(!row.some(b=>overlaps(x0,b)))break;
      row.sort((a,b)=>a.x-b.x);
      for(const b of row)if(overlaps(rightward,b))rightward=b.x+b.w+gapX;
      for(let i=row.length-1;i>=0;i--)if(overlaps(left,row[i]))left=row[i].x-unit.w-gapX;
      if(left>=10||rightward<=limit){
        x=left>=10&&(rightward>limit||x0-left<rightward-x0)?left:rightward;
        break;
      }
      y=nextRow;
    }
    for(const id of unit.ids){
      const box=positions.get(id);box.x+=x-unit.x;box.y+=y-unit.y;
    }
    unit.x=x;unit.y=y;fixed.push(unit);reserve(unit);
  }
  return {width:right,height:bottom};
}
const gatewayFrames=new Map();
function updateGatewayFrame(id,positions){
  const frame=gatewayFrames.get(id);
  if(!frame)return;
  const g=positions.get(id),s=positions.get(frame.subnetId),center=s.x+s.w/2;
  frame.hull.setAttribute('x',Math.min(s.x,g.x)-10);
  frame.hull.setAttribute('y',s.y-10);
  frame.bridge.setAttribute('d','M '+center+' '+(s.y+s.h)+' L '+center+' '+g.y);
}
function renderGatewayCompounds(svg,groups) {
  gatewayFrames.clear();
  for(const item of groups){
    const s=currentPositions.get(item.subnetId),g=currentPositions.get(item.gatewayId);
    const hull=svgEl('rect',{width:Math.max(s.w,g.w)+20,height:g.y+g.h-s.y+20,rx:15,class:'gateway-compound-hull'});
    const bridge=svgEl('path',{class:'gateway-compound-bridge'}),tip=svgEl('title');
    tip.textContent='Joined gateway presentation · router and subnet remain separate evidence records';
    gatewayFrames.set(item.gatewayId,{...item,hull,bridge});
    updateGatewayFrame(item.gatewayId,currentPositions);
    hull.append(tip);svg.append(hull,bridge);
  }
}
function expandGatewayCompanions(ids) { const result=new Set(ids);for(const id of [...result]){const companion=gatewayCompanions.get(id);if(companion)result.add(companion);}return[...result]; }
  function edgeAnchor(from,to) { const x=from.x+from.w/2,y=from.y+from.h/2,targetX=to.x+to.w/2,targetY=to.y+to.h/2,dx=targetX-x,dy=targetY-y;if(!dx&&!dy)return{x,y};if(from.circular){const radiusX=Math.max(1,from.w/2),radiusY=Math.max(1,from.h/2),scale=1/Math.sqrt(dx*dx/(radiusX*radiusX)+dy*dy/(radiusY*radiusY));return{x:x+dx*scale,y:y+dy*scale};}const scale=1/Math.max(Math.abs(dx)/(from.w/2),Math.abs(dy)/(from.h/2));return{x:x+dx*scale,y:y+dy*scale}; }
  function edgeRouteKey(edge) { return String(edge.id||`${edge.source}:${edge.target}:${edge.relation||'connection'}`); }
  function effectiveConnectionStyle(edge,route=edgeRoutes.get(edgeRouteKey(edge))) {
    if(['direct','orthogonal','curved'].includes(route?.style))return route.style;
    if(legacyLines&&edge.relation==='manual_subnet')return 'direct';
    if(legacyLines&&edgeStyle==='hybrid'&&!Object.hasOwn(mapRelations,edge.relation)){
      return /membership/.test(edge.relation||'')?'direct':'orthogonal';
    }
    return displayShape(edge.relation,edgeStyle,hybridRules);
  }
  function connectionStyleReason(edge){
    const shape=lineLabels[effectiveConnectionStyle(edge)];
    const route=edgeRoutes.get(edgeRouteKey(edge));
    if(['direct','orthogonal','curved'].includes(route?.style))return shape+' · individual override';
    if(legacyLines)return shape+' · original saved style';
    if(edgeStyle==='hybrid')return shape+' · Hybrid rule for '+(Object.hasOwn(mapRelations,edge.relation)?mapRelations[edge.relation][0]:'other relationships');
    return shape+' · '+mapModes[layoutMode]+' map style';
  }
  function effectiveEdgeDirection(start,end,route) { return route?.direction==='vertical'||route?.direction==='horizontal'?route.direction:(Math.abs(end.y-start.y)>=Math.abs(end.x-start.x)?'vertical':'horizontal'); }
  function endpointLabelBounds(value,x,y,textAnchor) { const width=Math.max(68,String(value||'').length*6.6+14),height=19,left=textAnchor==='start'?x-3:textAnchor==='end'?x-width+3:x-width/2;return{left,right:left+width,top:y-height/2,bottom:y+height/2}; }
  function labelBoxesOverlap(left,right,padding=4) { return left.left<right.right+padding&&left.right>right.left-padding&&left.top<right.bottom+padding&&left.bottom>right.top-padding; }
  function positionEndpointLabel(label,anchor,other,obstacles=[],occupied=[],stack=null) {
    if(!label)return;
    const dx=other.x-anchor.x,dy=other.y-anchor.y,span=Math.hypot(dx,dy)||1,ux=dx/span,uy=dy/span;
    const align=Math.abs(ux)<.46?'middle':ux>=0?'start':'end';
    const maximum=Math.max(40,Math.min(150,span*.45)),offsets=[];
    for(let d=38;d<maximum;d+=18)offsets.push(d);
    offsets.push(maximum,24,12);
    function place(x,y,alignment,offset){
      const box=endpointLabelBounds(label.textContent,x,y,alignment);
      if(box.left<2||box.top<2||box.right>mapSize.width-2||box.bottom>mapSize.height-2)return false;
      if(obstacles.some(b=>labelBoxesOverlap(box,b,3))||occupied.some(b=>labelBoxesOverlap(box,b,6)))return false;
      label.removeAttribute('visibility');
      label.setAttribute('x',x);label.setAttribute('y',y);
      label.setAttribute('text-anchor',alignment);label.setAttribute('dominant-baseline','middle');
      label.dataset.labelOffset=String(Math.round(offset));occupied.push(box);
      return true;
    }
    if(stack){
      const x=(stack.left+stack.right)/2;
      for(const y of [stack.bottom+14,stack.top-14])
        if(place(x,y,'middle',Math.hypot(x-anchor.x,y-anchor.y)))return;
    }
    // A short connection may only have room above or below its caption.
    for(const shift of [0,-24,24,-44,44,-64,64,-84,84,-104,104]){
      for(const offset of offsets){
        if(place(anchor.x+ux*offset-uy*shift,anchor.y+uy*offset+ux*shift,align,offset))return;
      }
    }
    // Never paint over another interface or box. The evidence remains
    // available by selecting the connection if the board is this tight.
    label.setAttribute('visibility','hidden');
  }
  function edgeMidpointLabelBounds(item) { if(!item.label)return null;const x=Number(item.label.getAttribute('x')),y=Number(item.label.getAttribute('y')),lines=item.labelLines||[],width=Math.max(74,...lines.map(value=>String(value||'').length*6.8+14)),height=Math.max(19,lines.length*13+6);return{left:x-width/2,right:x+width/2,top:y-12,bottom:y-12+height}; }
  function resolveEndpointLabelCollisions(edgeVisuals,positions) {
    const obstacles=[...positions.values(),...visibleManualCards()].map(box=>({
      left:box.x-7,right:box.x+box.w+7,top:box.y-7,bottom:box.y+box.h+7
    }));
    for(const {joint,half} of lineGroups)obstacles.push({
      left:joint.x-half-5,right:joint.x+half+5,top:joint.y-20,bottom:joint.y+20
    });
    const occupied=[],entries=[];
    for(const item of edgeVisuals){
      const a=positions.get(item.edge.source),b=positions.get(item.edge.target);
      if(!a||!b)continue;
      const [start,end]=lineAnchors(item,a,b),caption=edgeMidpointLabelBounds(item);
      if(caption)obstacles.push(caption);
      // Keep two-ended links labelled at their own ends. A single interface
      // address can sit immediately below or above its matching name.
      const stack=caption&&item.edge.interface_label&&!item.targetEndpointLabel&&
        item.edge.relation!=='transit_segment'&&!item.sourceEndpointLabel?.dataset.portSpeed?caption:null;
      if(item.sourceEndpointLabel)entries.push({label:item.sourceEndpointLabel,anchor:start,other:end,nodeId:item.edge.source,stack});
      if(item.targetEndpointLabel)entries.push({label:item.targetEndpointLabel,anchor:end,other:start,nodeId:item.edge.target});
    }
    entries.sort((left,right)=>String(left.nodeId).localeCompare(String(right.nodeId))||
      Math.atan2(left.other.y-left.anchor.y,left.other.x-left.anchor.x)-Math.atan2(right.other.y-right.anchor.y,right.other.x-right.anchor.x)||
      String(left.label.textContent).localeCompare(String(right.label.textContent)));
    for(const {label,anchor,other,stack} of entries)positionEndpointLabel(label,anchor,other,obstacles,occupied,stack);
  }
  function updateEdgeGeometry(item,positions) {
    const a=positions.get(item.edge.source),b=positions.get(item.edge.target);
    if(!a||!b)return;
    const [start,end]=lineAnchors(item,a,b),route=edgeRoutes.get(item.edgeId);
    const style=effectiveConnectionStyle(item.edge,route),shared=sharedEnds.get(item.edgeId);
    let x=(start.x+end.x)/2,y=(start.y+end.y)/2,path;
    item.style=style;item.direction=undefined;item.trunkCoordinate=undefined;
    if(style==='orthogonal'){
      const vertical=shared?!shared.ux:item.plan?.vertical??verticalLine(a,b,start,end,route);
      const ratio=Math.max(.08,Math.min(.92,Number(route?.ratio)||.5));
      const along=vertical?'x':'y';
      const move='M '+start.x+' '+start.y,last=' L '+end.x+' '+end.y;
      if(vertical){
        y=item.plan?.bend??start.y+(end.y-start.y)*ratio;
        path=move+' L '+start.x+' '+y+' L '+end.x+' '+y+last;
      }else{
        x=item.plan?.bend??start.x+(end.x-start.x)*ratio;
        path=move+' L '+x+' '+start.y+' L '+x+' '+end.y+last;
      }
      item.trunkMin=Math.min(start[along],end[along]);
      item.trunkMax=Math.max(start[along],end[along]);
      item.trunkCoordinate=vertical?y:x;
      item.direction=vertical?'vertical':'horizontal';
    }else path=style==='curved'?curvedPath(start,end):'M '+start.x+' '+start.y+' L '+end.x+' '+end.y;
    item.path.setAttribute('d',path);item.hit?.setAttribute('d',path);
    if(item.label){
      item.label.setAttribute('x',x);
      item.label.setAttribute('y',y-(item.labelLines?.length>1?12:7));
      for(const line of item.label.querySelectorAll('tspan'))line.setAttribute('x',x);
    }
    positionEndpointLabel(item.sourceEndpointLabel,start,end);
    positionEndpointLabel(item.targetEndpointLabel,end,start);
    if(item.handle){
      item.handle.setAttribute('cx',x);item.handle.setAttribute('cy',y);
      item.handle.dataset.direction=item.direction;
    }
  }
function interfaceAddressIdentity(value) { return String(value||'').trim().replace(/^\[|\]$/g,'').split('/')[0].toLowerCase(); }
function endpointCaption(edge,end,seen){
  const value=edge[end+'_interface_address'];
  if(!value)return null;
  if(!seen)return value; // Selected-only captions must exist on either relationship.
  // Neighbor and next-hop observations can report the very same interface.
  // Keep each underlying link available for inspection and selection.
  const iface=edge[end+'_interface_id'];
  const key=JSON.stringify([iface||edgePairKey(edge),edge[end],String(value).trim().toLowerCase()]);
  if(seen.has(key))return null;
  seen.add(key);
  return value;
}
function connectionLabelLines(edge) {
  const parts=String(edge.label||'').split(/\s+·\s+/).map(value=>value.trim()).filter(Boolean);
  const isAddress=value=>/^[0-9a-f:.]+(?:\/\d+)?$/i.test(value)&&/[.:]/.test(value);
  const isInterface=value=>/(interface|ethernet|serial|tunnel|loopback|vlan|port-channel|bundle|wan|outside|uplink)/i.test(value);
  const endpointAddresses=new Set([edge.source_interface_address,edge.target_interface_address].map(interfaceAddressIdentity).filter(Boolean));
  const distinct=address=>!endpointAddresses.has(interfaceAddressIdentity(address));
  const captions=parts.filter(part=>!isAddress(part));
  const addresses=parts.filter(isAddress);
  if(!addresses.length){
    const evidence=String(edge.evidence||'').match(/(?:\d{1,3}\.){3}\d{1,3}(?:\/\d+)?|(?:[0-9a-f]{0,4}:){2,}[0-9a-f]{0,4}\/\d+/i);
    if(evidence)addresses.push(evidence[0]);
  }
  const lines=[captions.find(isInterface),...addresses.filter(distinct),...captions];
  return [...new Set(lines.filter(Boolean))].slice(0,3);
}

function pointerClientPosition(svg,clientX,clientY) { const point=svg.createSVGPoint();point.x=clientX;point.y=clientY;return point.matrixTransform(svg.getScreenCTM().inverse()); }
function pointerPosition(svg,event) { return pointerClientPosition(svg,event.clientX,event.clientY); }
function edgePanVelocity(value,start,end) { const threshold=Math.min(72,Math.max(36,(end-start)/5)),maximum=22;if(value<start+threshold)return-Math.ceil(Math.min(1,(start+threshold-value)/threshold)*maximum);if(value>end-threshold)return Math.ceil(Math.min(1,(value-(end-threshold))/threshold)*maximum);return 0; }
  function capturePresentation() { const positions=new Map([...manualPositions].map(([id,value])=>[id,{...value}]));for(const [id,value] of currentPositions)positions.set(id,{...boardAnchor(value)});return {lineDisplay:{...lineDisplay},subnetExpansion,manualPositions:[...positions],groupedSizes:[...groupedSizes].map(([id,value])=>[id,{...value}]),endpointModes:[...endpointModes],endpointStyles:[...endpointStyles],endpointTypes:[...endpointTypes],endpointSortModes:[...endpointSortModes],edgeRoutes:[...edgeRoutes].map(([id,value])=>[id,{...value}]),manualDevices:[...manualDevices],annotations:[...annotations].map(([id,value])=>[id,{...value}]),lockedNodeIds:[...lockedNodeIds],hiddenNodeIds:[...hiddenNodeIds],parkedNodeIds:[...parkedNodeIds],knownNodeIds:[...topologyParkingUnitIds()],wanAnchor:wanAnchor?{...wanAnchor}:null,workspaceAreaScale,gridSize,lineMagnet,gatewayGrouping,wanGatewayPresentation,showPointToPointTransit,layoutMode,overlayMode,edgeStyle,hybridRules:{...hybridRules},lineFormat:legacyLines?0:1,lineChoices:{...lineChoices},defaultEndpointSort,minimapVisible,minimapSize:$('minimapSize')?.value||'medium',zoomLevel}; }
function replaceMapContents(target,entries) { target.clear();for(const [key,value] of entries||[])target.set(key,value); }
function updateHistoryButtons() { $('undoLayout').disabled=!undoStack.length;$('redoLayout').disabled=!redoStack.length;$('undoLayout').title=undoStack.length?`Ctrl+Z · Undo ${undoStack.at(-1).label}`:'Ctrl+Z · Nothing to undo';$('redoLayout').title=redoStack.length?`Ctrl+Y · Redo ${redoStack.at(-1).label}`:'Ctrl+Y · Nothing to redo'; }
// Zoom follows the viewport. Save it for reopening, but fitting is not an edit.
function presentationFingerprint(snapshot=capturePresentation()) { const {zoomLevel,...board}=snapshot;return JSON.stringify(board); }
function activeNamedLayout() { return activeLayoutKey===null?null:readNamedLayouts().find(layout=>layoutKey(layout)===activeLayoutKey)||null; }
function layoutSaveBlocks(action) { if(!layoutSaveInFlight)return false;$('notice').hidden=false;$('notice').textContent=`Wait for the current map save to finish before ${action}.`;$('notice').className='bad';return true; }
function canLoadLayout(item) { return Boolean(topology&&item&&!layoutSaveInFlight); }
function syncLayoutDirtyState() { if(cleanLayoutFingerprint===null)return;workingLayoutDirty=presentationFingerprint()!==cleanLayoutFingerprint;const active=activeNamedLayout(),selected=selectedNamedLayout(),canOverwrite=Boolean(active&&layoutOwnedByAnalyst(active)&&workingLayoutDirty&&!layoutSaveInFlight),mayPublish=!layoutSaveInFlight&&serverWorkspaceEnabled&&serverWorkspaceAnalyst?.role==='admin'&&selected&&layoutOwnedByAnalyst(selected),message=active?`Save changes overwrites ${active.name}. Save as new creates a separate personal layout.`:'This working layout has no saved copy. Enter a name and use Save as new.';$('layoutDirtyBar').hidden=!workingLayoutDirty;$('layoutDirtyMessage').textContent=message;$('saveCurrentLayout').disabled=!canOverwrite;$('expandedSaveCurrent').disabled=!canOverwrite;$('discardLayoutChanges').disabled=!workingLayoutDirty||layoutSaveInFlight;$('expandedSaveAsNew').disabled=layoutSaveInFlight;$('saveLayout').disabled=layoutSaveInFlight;$('loadLayout').disabled=!canLoadLayout(selected);$('resetLayout').disabled=layoutSaveInFlight;$('deleteLayout').disabled=layoutSaveInFlight||!selected||!layoutOwnedByAnalyst(selected);$('setDefaultLayout').disabled=layoutSaveInFlight||!selected;$('shareLayout').disabled=!mayPublish;$('unsavedOverwrite').disabled=layoutSaveInFlight||!active||!layoutOwnedByAnalyst(active);$('unsavedSaveAsNew').disabled=layoutSaveInFlight;$('unsavedDiscard').disabled=layoutSaveInFlight;$('unsavedStay').disabled=layoutSaveInFlight;updateLayoutWorkspaceStatus(); }
function markLayoutClean(layout,snapshot=capturePresentation()) { cleanLayoutSnapshot=JSON.parse(JSON.stringify(snapshot));cleanLayoutFingerprint=presentationFingerprint(cleanLayoutSnapshot);activeLayoutKey=layout?layoutKey(layout):null;workingLayoutDirty=false;syncLayoutDirtyState(); }
function establishLayoutBaseline() { if(layoutTopologyBaselineEstablished)return;if(!workingLayoutDirty)markLayoutClean(activeNamedLayout(),capturePresentation());layoutTopologyBaselineEstablished=true;openDefaultLayout(); }
function commitHistorySnapshot(snapshot,label) { if(JSON.stringify(snapshot)===JSON.stringify(capturePresentation()))return;undoStack.push({snapshot,label});if(undoStack.length>50)undoStack.shift();redoStack.length=0;updateHistoryButtons();syncLayoutDirtyState(); }
  function mapScopedLayoutIds(snapshot) {
    const nodes=topology?.nodes||[],present=new Set(nodes.map(node=>node.id)),aliases=new Map();
    for(const node of nodes){
      const colon=node.id.indexOf(':'),prefix=node.id.slice(0,colon+1),scoped=prefix+node.scope_id+':';
      if(!node.scope_id||!node.id.startsWith(scoped))continue;
      const legacy=prefix+node.id.slice(scoped.length);
      if(!present.has(legacy))aliases.set(legacy,aliases.has(legacy)?null:node.id);
    }
    if(!aliases.size)return snapshot;
    const translate=id=>aliases.get(id)||id,result={...snapshot};
    for(const field of ['manualPositions','groupedSizes','endpointModes','endpointStyles','endpointSortModes']){
      if(snapshot[field])result[field]=snapshot[field].map(([id,value])=>[translate(id),value]);
    }
    for(const field of ['lockedNodeIds','hiddenNodeIds','parkedNodeIds','knownNodeIds']){
      if(snapshot[field])result[field]=snapshot[field].map(translate);
    }
    return result;
  }
  // Saved boards supply a zoom ceiling on load. History restores content
  // in the current viewport, which may now be a different size.
  function restorePresentation(snapshot,keepView=false) { snapshot=mapScopedLayoutIds(snapshot);replaceMapContents(manualPositions,snapshot.manualPositions);replaceMapContents(groupedSizes,snapshot.groupedSizes);replaceMapContents(endpointModes,snapshot.endpointModes);replaceMapContents(endpointStyles,snapshot.endpointStyles);replaceMapContents(endpointTypes,Array.isArray(snapshot.endpointTypes)?snapshot.endpointTypes.filter(row=>Array.isArray(row)&&typeof row[0]==='string'&&row[1]&&typeof row[1]==='object'):[]);replaceMapContents(endpointSortModes,snapshot.endpointSortModes);replaceMapContents(edgeRoutes,snapshot.edgeRoutes);replaceMapContents(annotations,snapshot.annotations);replaceMapContents(manualDevices,snapshot.manualDevices);refreshMapScopes();lockedNodeIds.clear();for(const id of snapshot.lockedNodeIds||[])lockedNodeIds.add(id);hiddenNodeIds.clear();for(const id of snapshot.hiddenNodeIds||[])hiddenNodeIds.add(id);parkedNodeIds.clear();for(const id of snapshot.parkedNodeIds||[])parkedNodeIds.add(id);layoutBaselineNodeIds.clear();const baseline=snapshot.knownNodeIds||[...(snapshot.manualPositions||[]).map(entry=>entry[0]),...(snapshot.lockedNodeIds||[]),...(snapshot.hiddenNodeIds||[]),...(snapshot.parkedNodeIds||[])];for(const id of baseline)layoutBaselineNodeIds.add(id);protectLockedLayout=lockedNodeIds.size>0;wanAnchor=snapshot.wanAnchor?{...snapshot.wanAnchor}:null;workspaceAreaScale=4;gridSize=[20,40].includes(Number(snapshot.gridSize))?Number(snapshot.gridSize):0;lineMagnet=snapshot.lineMagnet!==false;gatewayGrouping=snapshot.gatewayGrouping||'joined';wanGatewayPresentation=snapshot.wanGatewayPresentation==='top'?'top':'portal';showPointToPointTransit=snapshot.showPointToPointTransit===true;layoutMode=snapshot.layoutMode||'web';overlayMode=snapshot.overlayMode||'none';restoreLineSettings(snapshot);lineDisplay=normalizedLines(snapshot.lineDisplay)||{...defaultLines};splitLineGroups.clear();subnetExpansion=snapshot.subnetExpansion==='nudge'?'nudge':'fit';groupScrollRows.clear();defaultEndpointSort=snapshot.defaultEndpointSort||'ip';minimapVisible=snapshot.minimapVisible!==false;if(!keepView)zoomLevel=Number(snapshot.zoomLevel)||1;selectedEdgeId=null;selectedAnnotationId=null;$('workspaceSize').value='4';$('gridSnap').value=String(gridSize);$('lineMagnet').value=lineMagnet?'on':'off';$('gatewayGrouping').value=gatewayGrouping;$('wanGatewayPresentation').value=wanGatewayPresentation;$('transitVisibility').value=showPointToPointTransit?'show':'hide';$('layoutPreset').value=layoutMode;$('overlayMode').value=overlayMode;$('edgeStyle').value=edgeStyle;$('endpointSort').value=defaultEndpointSort;protectLockedLayoutFromNewObjects();setMinimapVisibility(minimapVisible);setMinimapSize(snapshot.minimapSize||'medium');$('minimapSize').value=snapshot.minimapSize||'medium';renderMap();applyZoom();updateSelectionVisuals();updateOverlayLegend();
    if(keepView&&autoFitMap&&!reachFocus)fitBounds(currentContentBounds(),fitCeiling);
  }
function undoPresentation() { const entry=undoStack.pop();if(!entry)return;redoStack.push({snapshot:capturePresentation(),label:entry.label});restorePresentation(entry.snapshot,true);updateHistoryButtons();syncLayoutDirtyState(); }
function redoPresentation() { const entry=redoStack.pop();if(!entry)return;undoStack.push({snapshot:capturePresentation(),label:entry.label});restorePresentation(entry.snapshot,true);updateHistoryButtons();syncLayoutDirtyState(); }
function readNamedLayouts() { if(serverWorkspaceEnabled)return serverLayouts;try { const value=JSON.parse(localStorage.getItem(layoutStorageKey)||'[]');return Array.isArray(value)?value:[];}catch(error){return[];} }
function writeNamedLayouts(layouts) { localStorage.setItem(layoutStorageKey,JSON.stringify(layouts)); }
function layoutKey(layout) { return serverWorkspaceEnabled?layout.layout_id:layout.name; }
function layoutOwnedByAnalyst(layout) { return !serverWorkspaceEnabled||layout.owner===serverWorkspaceAnalyst?.username; }
function selectedNamedLayout() { const key=$('savedLayouts').value;return readNamedLayouts().find(layout=>layoutKey(layout)===key); }
function layoutIsDefault(layout) { return serverWorkspaceEnabled?Boolean(layout?.is_default):Boolean(layout&&localStorage.getItem(defaultLayoutStorageKey)===layout.name); }
function refreshNamedLayouts(preferred='') { const select=$('savedLayouts'),layouts=readNamedLayouts(),current=preferred||select.value;select.replaceChildren(new Option('Personal and shared layouts…',''));for(const layout of layouts.sort((a,b)=>String(a.name).localeCompare(String(b.name)))){const shared=serverWorkspaceEnabled&&layout.visibility==='shared',mine=layoutOwnedByAnalyst(layout),marker=layoutIsDefault(layout)?' · default':'',label=(shared&&!mine?`${layout.name} · shared by ${layout.owner}`:layout.name)+marker;select.append(new Option(label,layoutKey(layout)));}select.value=layouts.some(layout=>layoutKey(layout)===current)?current:'';const selected=selectedNamedLayout(),isDefault=layoutIsDefault(selected);$('loadLayout').disabled=!canLoadLayout(selected);$('setDefaultLayout').disabled=layoutSaveInFlight||!selected;$('setDefaultLayout').textContent=isDefault?'★':'☆';$('setDefaultLayout').setAttribute('aria-label',isDefault?'Clear selected default layout':'Set selected layout as default');$('setDefaultLayout').title=isDefault?'This layout opens first; click to clear the default':'Make this the layout that opens first';$('deleteLayout').disabled=layoutSaveInFlight||!selected||!layoutOwnedByAnalyst(selected);const mayPublish=!layoutSaveInFlight&&serverWorkspaceEnabled&&serverWorkspaceAnalyst?.role==='admin'&&selected&&layoutOwnedByAnalyst(selected);$('shareLayout').disabled=!mayPublish;$('shareLayout').textContent=selected?.visibility==='shared'?'Unpublish layout':'Publish layout'; }
{PRESET_SCRIPT}
{LINE_SCRIPT}
{VLAN_SCRIPT}
{TECHNICAL_SCRIPT}
let pendingDefaultLayout=null,preferencesReady=false;
function openDefaultLayout(){
  // Both requests run in parallel. Resolve legacy IDs before applying
  // positions or parking objects that appear new to a locked board.
  if(!topology||!preferencesReady)return;
  preferencesReady=false;
  $('openPresets').disabled=false;
  const preferred=pendingDefaultLayout;
  pendingDefaultLayout=null;
  if(workingLayoutDirty||activeLayoutKey||layoutSaveInFlight)return;
  if(!preferred){
    if(!reachFocus&&(preferences.startup!=='hierarchy'||preferredDisplay('hierarchy'))){
      setDisplay(initialDisplay());
      renderMap();
      fitMap();
      markLayoutClean(null);
    }
    return;
  }
  restorePresentation(preferred.snapshot||{});
  $('layoutName').value=preferred.name;
  $('expandedLayoutName').value=preferred.name;
  if(!reachFocus)fitBounds(currentContentBounds(),zoomLevel);
  markLayoutClean(preferred);
  $('notice').textContent=`Opened default layout ${preferred.name}.`;
  $('notice').className='good';
}
async function initializeNamedLayouts() {
  try{
    const response=await fetch('/api/workspaces/layouts'),data=await response.json();
    if(response.ok&&data.server_persistence){
      serverWorkspaceEnabled=true;
      serverWorkspaceAnalyst=data.analyst;
      serverLayouts=data.layouts||[];
      $('shareLayout').hidden=serverWorkspaceAnalyst.role!=='admin';
    }
    readPreferences(response,data);
  }catch(error){serverWorkspaceEnabled=false;}
  preferencesReady=true;
  pendingDefaultLayout=readNamedLayouts().find(layout=>layoutIsDefault(layout));
  refreshNamedLayouts(pendingDefaultLayout?layoutKey(pendingDefaultLayout):'');
  openDefaultLayout();
}
async function persistNamedLayout(name,snapshot,existing=null) { if(layoutSaveBlocks('starting another save'))return null;const savedFingerprint=presentationFingerprint(snapshot);layoutSaveInFlight=true;syncLayoutDirtyState();try{let saved;if(serverWorkspaceEnabled){const payload={name,snapshot};if(existing){payload.layout_id=existing.layout_id;payload.expected_version=existing.version;}const response=await fetch('/api/workspaces/layouts',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});saved=await response.json();if(!response.ok)throw new Error(saved.detail||'Layout could not be saved');saved.is_default=Boolean(existing?.is_default);serverLayouts=serverLayouts.filter(layout=>layout.layout_id!==saved.layout_id);serverLayouts.push(saved);}else{const layouts=readNamedLayouts();saved={...(existing||{}),name,savedAt:new Date().toISOString(),snapshot};const index=existing?layouts.findIndex(layout=>layoutKey(layout)===layoutKey(existing)):-1;if(index>=0)layouts.splice(index,1,saved);else layouts.push(saved);writeNamedLayouts(layouts);}activeLayoutKey=layoutKey(saved);cleanLayoutSnapshot=JSON.parse(JSON.stringify(snapshot));cleanLayoutFingerprint=savedFingerprint;$('layoutName').value=name;$('expandedLayoutName').value=name;refreshNamedLayouts(activeLayoutKey);syncLayoutDirtyState();const currentWasSaved=!workingLayoutDirty,storageLabel=serverWorkspaceEnabled?'personal layout':'private browser layout';$('notice').textContent=currentWasSaved?`Saved ${existing?'changes to':'new'} ${storageLabel} ${name}.`:`Saved ${name}, but newer map changes still need to be saved.`;$('notice').className='good';return{saved,currentWasSaved};}catch(error){$('notice').textContent=`Map changes were not saved: ${error.message}`;$('notice').className='bad';return null;}finally{layoutSaveInFlight=false;syncLayoutDirtyState();} }
async function saveNamedLayout() { if(layoutSaveBlocks('starting another save'))return null;const name=$('layoutName').value.trim();if(!name){$('notice').textContent='Enter a new layout name before using Save as new.';$('notice').className='bad';return null;}const existing=readNamedLayouts().find(layout=>layoutOwnedByAnalyst(layout)&&layout.name.toLowerCase()===name.toLowerCase());if(existing){$('notice').textContent=`${existing.name} already exists. Use Save changes to overwrite the loaded layout, or enter a different name.`;$('notice').className='bad';return null;}return persistNamedLayout(name,capturePresentation(),null); }
async function overwriteCurrentLayout(confirmed=false) { if(layoutSaveBlocks('starting another save'))return null;const item=activeNamedLayout();if(!item||!layoutOwnedByAnalyst(item)){$('notice').textContent='The current map is not your saved layout. Use Save as new to create a personal copy.';$('notice').className='bad';return null;}if(!confirmed&&!confirm(`Overwrite ${item.name} with the current map changes?`))return null;return persistNamedLayout(item.name,capturePresentation(),item); }
function performLoadNamedLayout(item) { const before=capturePresentation();restorePresentation(item.snapshot||{});commitHistorySnapshot(before,`load ${item.name}`);activeLayoutKey=layoutKey(item);$('layoutName').value=item.name;$('expandedLayoutName').value=item.name;fitBounds(currentContentBounds(),zoomLevel);markLayoutClean(item);$('notice').textContent=`Loaded ${item.visibility==='shared'?'shared':'personal'} layout ${item.name}.`;$('notice').className='good'; }
function loadNamedLayout() { if(layoutSaveBlocks('loading another layout'))return;const item=selectedNamedLayout();if(!canLoadLayout(item))return;if(workingLayoutDirty){openUnsavedLayoutDialog(`Loading ${item.name} will replace the current edited map.`,()=>performLoadNamedLayout(item));return;}performLoadNamedLayout(item); }
function discardLayoutChanges(confirmed=false) {
  if(layoutSaveBlocks('discarding map changes')||!cleanLayoutSnapshot)return false;
  if(!confirmed&&!confirm('Discard all unsaved map changes and return to the last saved state?'))return false;
  restorePresentation(cleanLayoutSnapshot,true);
  undoStack.length=0;redoStack.length=0;updateHistoryButtons();
  // Restore can place or park devices discovered since the previous baseline.
  // Only an explicit discard accepts that restored board as clean.
  markLayoutClean(activeNamedLayout());
  $('notice').textContent='Discarded unsaved map changes.';$('notice').className='good';
  return true;
}
function closeUnsavedLayoutDialog() { if(layoutSaveBlocks('closing the save prompt'))return false;pendingLayoutTransition=null;$('unsavedLayoutDialog').close();return true; }
function openUnsavedLayoutDialog(prompt,action) { if(layoutSaveBlocks('starting another layout action'))return false;pendingLayoutTransition=action;$('unsavedLayoutPrompt').textContent=`${prompt} Save the current map, discard it, or stay on Map.`;const active=activeNamedLayout(),suggested=$('layoutName').value.trim()||`${active?.name||'Map layout'} copy`;$('unsavedNewLayoutName').value=active&&suggested.toLowerCase()===active.name.toLowerCase()?`${active.name} copy`:suggested;$('unsavedOverwrite').disabled=!active||!layoutOwnedByAnalyst(active);$('unsavedLayoutDialog').showModal();return true; }
function continuePendingLayoutTransition() { const action=pendingLayoutTransition;pendingLayoutTransition=null;$('unsavedLayoutDialog').close();if(action)action(); }
async function saveBeforeLayoutTransition(overwrite) { let result;if(overwrite)result=await overwriteCurrentLayout(true);else{const name=$('unsavedNewLayoutName').value.trim();$('layoutName').value=name;$('expandedLayoutName').value=name;result=await saveNamedLayout();}if(result?.currentWasSaved&&!workingLayoutDirty)continuePendingLayoutTransition();else if(result)$('unsavedLayoutPrompt').textContent='An earlier map version was saved, but newer edits are still present. Save again, discard them, or stay on Map.'; }
async function setSelectedLayoutDefault() { if(layoutSaveBlocks('changing the default layout'))return;const item=selectedNamedLayout();if(!item)return;const clear=layoutIsDefault(item);if(serverWorkspaceEnabled){try{const url=clear?'/api/workspaces/layouts/default/clear':`/api/workspaces/layouts/${encodeURIComponent(item.layout_id)}/default`,response=await fetch(url,{method:'POST'}),result=await response.json();if(!response.ok)throw new Error(result.detail||'Default layout could not be changed');for(const layout of serverLayouts)layout.is_default=!clear&&layout.layout_id===item.layout_id;}catch(error){$('notice').textContent=error.message;$('notice').className='bad';return;}}else{if(clear)localStorage.removeItem(defaultLayoutStorageKey);else localStorage.setItem(defaultLayoutStorageKey,item.name);}refreshNamedLayouts(layoutKey(item));$('notice').textContent=clear?'Default map layout cleared.':`${item.name} will open first on the Map page.`;$('notice').className='good'; }
async function deleteNamedLayout() { if(layoutSaveBlocks('deleting a saved layout'))return;const item=selectedNamedLayout();if(!item||!layoutOwnedByAnalyst(item))return;const location=serverWorkspaceEnabled?'your workspace':'this browser';if(!confirm(`Delete saved layout ${item.name} from ${location}?`))return;if(serverWorkspaceEnabled){try{const response=await fetch(`/api/workspaces/layouts/${encodeURIComponent(item.layout_id)}?expected_version=${item.version}`,{method:'DELETE'}),result=await response.json();if(!response.ok)throw new Error(result.detail||'Layout could not be deleted');serverLayouts=serverLayouts.filter(layout=>layout.layout_id!==item.layout_id);}catch(error){$('notice').textContent=error.message;$('notice').className='bad';return;}}else{if(layoutIsDefault(item))localStorage.removeItem(defaultLayoutStorageKey);writeNamedLayouts(readNamedLayouts().filter(layout=>layout.name!==item.name));}const deletedCurrent=activeLayoutKey===layoutKey(item),preserveUnsavedChanges=deletedCurrent&&workingLayoutDirty;refreshNamedLayouts();if(deletedCurrent){activeLayoutKey=null;if(preserveUnsavedChanges)syncLayoutDirtyState();else markLayoutClean(null,capturePresentation());}$('layoutName').value='';$('expandedLayoutName').value='';$('notice').textContent=preserveUnsavedChanges?`Deleted personal layout ${item.name}. The visible map still has unsaved changes; use Save as new to keep them.`:`Deleted personal layout ${item.name}.`;$('notice').className='good'; }
async function publishSelectedLayout() { if(layoutSaveBlocks('changing layout sharing'))return;const item=selectedNamedLayout();if(!serverWorkspaceEnabled||serverWorkspaceAnalyst?.role!=='admin'||!item||!layoutOwnedByAnalyst(item))return;const shared=item.visibility!=='shared';if(!confirm(`${shared?'Publish':'Unpublish'} layout ${item.name}?`))return;try{const response=await fetch(`/api/workspaces/layouts/${encodeURIComponent(item.layout_id)}/publish`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({shared})}),saved=await response.json();if(!response.ok)throw new Error(saved.detail||'Layout sharing could not be changed');saved.is_default=Boolean(item.is_default);serverLayouts=serverLayouts.filter(layout=>layout.layout_id!==saved.layout_id);serverLayouts.push(saved);refreshNamedLayouts(saved.layout_id);$('notice').textContent=shared?`Published ${item.name} for other analysts to load.`:`Returned ${item.name} to your personal workspace.`;$('notice').className='good';}catch(error){$('notice').textContent=error.message;$('notice').className='bad';} }
  function emptyDetails() { $('details').innerHTML='<h2>Device details</h2><div class="details-empty">Select a connection, device, subnet, or host on the map.</div>';syncDetailsVisibility(true); }
  function updateEdgeTools() { const tools=$('edgeTools'),direction=$('edgeDirection'),style=$('edgeRouteStyle'),route=selectedEdgeId?edgeRoutes.get(selectedEdgeId):null;tools.hidden=!editMode||!selectedEdgeId;if(tools.hidden)return;const item=[...document.querySelectorAll('.edge-hit')].find(element=>element.dataset.edgeId===selectedEdgeId),label=item?.dataset.edgeLabel||selectedEdgeId,effective=item?.dataset.edgeStyle||'direct';$('edgeSelectionLabel').textContent=`Connection · ${short(label,34)}`;$('edgeSelectionLabel').title=label;style.value=route?.style||'inherit';direction.value=route?.direction||'auto';direction.disabled=effective!=='orthogonal';$('centerEdgeBend').disabled=effective!=='orthogonal'; }
  function clearEdgeSelection(render=false) { clearConnectionInspector();if(!selectedEdgeId)return;selectedEdgeId=null;$('edgeTools').hidden=true;if(render)renderMap();else{document.querySelectorAll('.edge.selected').forEach(item=>item.classList.remove('selected'));document.querySelectorAll('.edge-route-handle').forEach(item=>item.remove());} }
  function selectEdge(id) {
    const connection=visibleConnections.get(id);
    if(!connection)return;
    selectedEdgeId=editMode?id:null;
    inspectedEdgeId=id;
    previewInterfaceId=null;
    clearAnnotationSelection(false);
    selectedNodeIds.clear();
    selectedId=null;
    parkingFocusId=null;
    if(editMode)renderMap();
    else { updateSelectionVisuals();updateConnectionHighlights(); }
    showConnectionDetails(connection);
  }
  function setSelectedEdgeStyle(style) { if(!selectedEdgeId)return;const before=capturePresentation(),current={...(edgeRoutes.get(selectedEdgeId)||{})};if(style==='inherit')delete current.style;else current.style=style;if(!Object.keys(current).length)edgeRoutes.delete(selectedEdgeId);else edgeRoutes.set(selectedEdgeId,current);renderMap();commitHistorySnapshot(before,'connection style override'); }
  function setSelectedEdgeDirection(direction) { if(!selectedEdgeId)return;const before=capturePresentation(),current={...(edgeRoutes.get(selectedEdgeId)||{})};if(direction==='auto'){delete current.direction;delete current.ratio;}else{current.direction=direction;current.ratio=current.ratio||.5;}if(!Object.keys(current).length)edgeRoutes.delete(selectedEdgeId);else edgeRoutes.set(selectedEdgeId,current);renderMap();commitHistorySnapshot(before,'connection direction'); }
  function centerSelectedEdgeBend() { if(!selectedEdgeId)return;const before=capturePresentation(),current=edgeRoutes.get(selectedEdgeId),hit=[...document.querySelectorAll('.edge-hit')].find(element=>element.dataset.edgeId===selectedEdgeId),direction=current?.direction||hit?.dataset.edgeDirection||'vertical';edgeRoutes.set(selectedEdgeId,{direction,ratio:.5});renderMap();commitHistorySnapshot(before,'center connection bend'); }
  function enableEdgeRouteHandle(handle,item,positions,svg,edgeVisuals) { let start=null,before=null,direction=null;handle.onpointerdown=event=>{if(event.button!==0)return;event.preventDefault();event.stopPropagation();before=capturePresentation();start=pointerPosition(svg,event);direction=handle.dataset.direction||'vertical';handle.setPointerCapture(event.pointerId);};handle.onpointermove=event=>{if(!start)return;event.preventDefault();event.stopPropagation();const a=positions.get(item.edge.source),b=positions.get(item.edge.target);if(!a||!b)return;const point=pointerPosition(svg,event),edgeStart=edgeAnchor(a,b),edgeEnd=edgeAnchor(b,a),span=direction==='vertical'?edgeEnd.y-edgeStart.y:edgeEnd.x-edgeStart.x,startCoordinate=direction==='vertical'?edgeStart.y:edgeStart.x;let coordinate=direction==='vertical'?point.y:point.x;if(gridSize)coordinate=Math.round(coordinate/gridSize)*gridSize;if(lineMagnet){const perpendicularMin=direction==='vertical'?Math.min(edgeStart.x,edgeEnd.x):Math.min(edgeStart.y,edgeEnd.y),perpendicularMax=direction==='vertical'?Math.max(edgeStart.x,edgeEnd.x):Math.max(edgeStart.y,edgeEnd.y),candidates=edgeVisuals.filter(other=>other!==item&&other.direction===direction&&other.trunkCoordinate!==undefined&&Math.max(perpendicularMin,other.trunkMin)<=Math.min(perpendicularMax,other.trunkMax)+28).map(other=>other.trunkCoordinate).filter(value=>Math.abs(value-coordinate)<=20);if(candidates.length)coordinate=candidates.sort((left,right)=>Math.abs(left-coordinate)-Math.abs(right-coordinate))[0];}const ratio=Math.max(.08,Math.min(.92,Math.abs(span)<1?.5:(coordinate-startCoordinate)/span));edgeRoutes.set(item.edgeId,{direction,ratio});item.plan=null;updateEdgeGeometry(item,positions);};const finish=event=>{if(!start)return;event.preventDefault();event.stopPropagation();if(handle.hasPointerCapture(event.pointerId))handle.releasePointerCapture(event.pointerId);if(before)commitHistorySnapshot(before,'move connection bend');start=null;before=null;direction=null;updateEdgeTools();renderMap();};handle.onpointerup=finish;handle.onpointercancel=finish;handle.onclick=event=>event.stopPropagation(); }
  function annotationTypeLabel(type) { return type==='rectangle'?'Box':type==='ellipse'?'Ellipse':'Label'; }
  function normalizeAnnotationAngle(value) { let angle=Number(value)||0;angle=((angle+180)%360+360)%360-180;return Math.round(angle*10)/10; }
  function annotationTransform(item) { return `translate(${item.x} ${item.y}) rotate(${normalizeAnnotationAngle(item.angle)} ${item.w/2} ${item.h/2})`; }
  function annotationGroupKey(id,item=annotations.get(id)) { return item?.groupId||id; }
  function annotationGroupEntries(id=selectedAnnotationId) { const item=id?annotations.get(id):null;if(!item)return[];const key=annotationGroupKey(id,item);return[...annotations].map(([entryId,entryItem])=>({id:entryId,item:entryItem})).filter(entry=>annotationGroupKey(entry.id,entry.item)===key); }
  function annotationsShareGroup(leftId,rightId) { if(!leftId||!rightId)return false;return annotationGroupKey(leftId)===annotationGroupKey(rightId); }
  function updateAnnotationTools() { const item=selectedAnnotationId?annotations.get(selectedAnnotationId):null,tools=$('annotationTools');tools.hidden=!item;if(!item)return;const pieces=annotationGroupEntries();$('annotationText').value=item.text||'';$('selectedAnnotationColor').value=item.color||'#57d6bf';$('annotationShape').value=item.type||'label';$('annotationShape').disabled=pieces.length>1;$('annotationRotation').value=String(normalizeAnnotationAngle(item.angle));$('mergeAnnotations').disabled=item.type==='label';$('mergeAnnotations').textContent=pieces.length>1?'Add touching shapes to group':'Group touching shapes'; }
  function clearAnnotationSelection(render=false) { if(!selectedAnnotationId)return;selectedAnnotationId=null;$('annotationTools').hidden=true;if(render)renderMap();else document.querySelectorAll('.map-annotation.selected').forEach(item=>item.classList.remove('selected')); }
  function selectAnnotation(id) { if(!annotations.has(id))return;selectedAnnotationId=id;selectedEdgeId=null;selectedNodeIds.clear();selectedId=null;emptyDetails();renderMap(); }
  function beginAnnotationTextEdit(id) { if(!annotations.has(id))return;if(annotationClickRenderTimer){clearTimeout(annotationClickRenderTimer);annotationClickRenderTimer=null;}if(!editMode)setEditMode(true);selectAnnotation(id);setMapControlsVisibility(true);requestAnimationFrame(()=>{$('annotationText').focus();$('annotationText').select();}); }
  function addAnnotation(type) { const before=capturePresentation(),canvas=$('mapCanvas'),centerX=(canvas.scrollLeft-(canvas.mapInsetX||0)+canvas.clientWidth/2)/zoomLevel,centerY=(canvas.scrollTop-(canvas.mapInsetY||0)+canvas.clientHeight/2)/zoomLevel,size=type==='label'?{w:210,h:58}:type==='ellipse'?{w:280,h:170}:{w:320,h:190},id=`annotation:${Date.now()}:${Math.random().toString(16).slice(2,8)}`,x=Math.max(10,Math.min(mapSize.width-size.w-10,snapCoordinate(centerX-size.w/2))),y=Math.max(mapTopInset,Math.min(mapSize.height-size.h-10,snapCoordinate(centerY-size.h/2))),text=type==='label'?'New text':type==='ellipse'?'New ellipse':'New box';annotations.set(id,{type,text,color:$('markupColor').value||'#57d6bf',angle:0,x,y,...size});selectedAnnotationId=id;selectedEdgeId=null;selectedNodeIds.clear();selectedId=null;renderMap();commitHistorySnapshot(before,`add ${annotationTypeLabel(type).toLowerCase()}`);setMapControlsVisibility(true);requestAnimationFrame(()=>{$('annotationText').focus();$('annotationText').select();}); }
  function annotationBounds(item) { const angle=normalizeAnnotationAngle(item.angle)*Math.PI/180,c=Math.abs(Math.cos(angle)),s=Math.abs(Math.sin(angle)),w=item.w*c+item.h*s,h=item.w*s+item.h*c,cx=item.x+item.w/2,cy=item.y+item.h/2;return{left:cx-w/2,top:cy-h/2,right:cx+w/2,bottom:cy+h/2}; }
  function annotationContainsPoint(item,x,y) { const angle=normalizeAnnotationAngle(item.angle)*Math.PI/180,c=Math.cos(angle),s=Math.sin(angle),cx=item.x+item.w/2,cy=item.y+item.h/2,dx=x-cx,dy=y-cy,localX=dx*c+dy*s,localY=-dx*s+dy*c;if(item.type==='ellipse')return(localX*localX)/((item.w/2)**2)+(localY*localY)/((item.h/2)**2)<=1;return Math.abs(localX)<=item.w/2&&Math.abs(localY)<=item.h/2; }
  function nearestShapeForLabel(labelId,label) { const labelBounds=annotationBounds(label),labelCenter={x:(labelBounds.left+labelBounds.right)/2,y:(labelBounds.top+labelBounds.bottom)/2};let best=null;for(const [id,item] of annotations){if(id===labelId||item.type==='label')continue;const bounds=annotationBounds(item),touching=annotationBoundsOverlap(labelBounds,bounds),dx=Math.max(bounds.left-labelBounds.right,labelBounds.left-bounds.right,0),dy=Math.max(bounds.top-labelBounds.bottom,labelBounds.top-bounds.bottom,0),gap=Math.hypot(dx,dy),centerDistance=Math.hypot(item.x+item.w/2-labelCenter.x,item.y+item.h/2-labelCenter.y),score=[touching?0:1,gap,centerDistance];if(!best||score[0]<best.score[0]||score[0]===best.score[0]&&(score[1]<best.score[1]||score[1]===best.score[1]&&score[2]<best.score[2]))best={id,item,score};}return best; }
  function attachedLabelsForShapes(shapeIds) { const shapes=new Set(shapeIds),entries=[];for(const [id,item] of annotations){if(item.type!=='label')continue;const owner=nearestShapeForLabel(id,item);if(owner&&shapes.has(owner.id))entries.push({id,item});}return entries; }
  function annotationFollowersForNodeMove(nodeIds,positions=currentPositions) { const moving=new Set(nodeIds),groups=new Map();for(const [id,item] of annotations){const key=item.groupId||id;if(!groups.has(key))groups.set(key,[]);groups.get(key).push({id,item});}const followers=new Set(),movingShapes=new Set();for(const entries of groups.values()){const contained=[];for(const [nodeId,box] of positions){const centerX=box.x+box.w/2,centerY=box.y+box.h/2;if(entries.some(entry=>annotationContainsPoint(entry.item,centerX,centerY)))contained.push(nodeId);}if(!contained.length||contained.filter(id=>moving.has(id)).length<=contained.length/2)continue;for(const entry of entries){followers.add(entry.id);if(entry.item.type!=='label')movingShapes.add(entry.id);}}for(const entry of attachedLabelsForShapes(movingShapes))followers.add(entry.id);return[...followers]; }
  function moveFollowerAnnotations(ids,origins,dx,dy) { const entries=[];for(const id of ids){const item=annotations.get(id),origin=origins.get(id);if(!item||!origin)continue;item.x=origin.x+dx;item.y=origin.y+dy;entries.push({id,item});}refreshAnnotationTransforms(entries); }
  function annotationEntriesBounds(entries) { const bounds=entries.map(entry=>annotationBounds(entry.item));return{left:Math.min(...bounds.map(item=>item.left)),top:Math.min(...bounds.map(item=>item.top)),right:Math.max(...bounds.map(item=>item.right)),bottom:Math.max(...bounds.map(item=>item.bottom))}; }
  function annotationBoundsOverlap(a,b) { return a.left<=b.right&&a.right>=b.left&&a.top<=b.bottom&&a.bottom>=b.top; }
  function refreshAnnotationTransforms(entries) { const wanted=new Map(entries.map(entry=>[entry.id,entry.item]));for(const element of document.querySelectorAll('.map-annotation')){const entry=wanted.get(element.dataset.annotation);if(entry)element.setAttribute('transform',annotationTransform(entry));} }
  function rotateAnnotationEntries(entries,origins,center,delta) { const radians=delta*Math.PI/180,c=Math.cos(radians),s=Math.sin(radians);for(const entry of entries){const origin=origins.get(entry.id),dx=origin.cx-center.x,dy=origin.cy-center.y,nx=center.x+dx*c-dy*s,ny=center.y+dx*s+dy*c;entry.item.x=nx-entry.item.w/2;entry.item.y=ny-entry.item.h/2;entry.item.angle=normalizeAnnotationAngle(origin.angle+delta);} }
  function editSelectedAnnotation(field,value) { const item=selectedAnnotationId?annotations.get(selectedAnnotationId):null;if(!item)return;const before=capturePresentation();if(field==='angle'){const target=normalizeAnnotationAngle(value),entries=annotationGroupEntries(),bounds=annotationEntriesBounds(entries),center={x:(bounds.left+bounds.right)/2,y:(bounds.top+bounds.bottom)/2},origins=new Map(entries.map(entry=>[entry.id,{cx:entry.item.x+entry.item.w/2,cy:entry.item.y+entry.item.h/2,angle:normalizeAnnotationAngle(entry.item.angle)}]));rotateAnnotationEntries(entries,origins,center,normalizeAnnotationAngle(target-item.angle));}else if(field==='color'&&item.groupId){for(const entry of annotationGroupEntries())entry.item.color=value;}else item[field]=value;renderMap();commitHistorySnapshot(before,'edit annotation'); }
  function mergeOverlappingAnnotations() { const selected=selectedAnnotationId?annotations.get(selectedAnnotationId):null;if(!selected||selected.type==='label')return;const candidates=[...annotations].map(([id,item])=>({id,item})).filter(entry=>entry.item.type!=='label'),starting=annotationGroupEntries(),merged=new Set(starting.map(entry=>entry.id));let changed=true;while(changed){changed=false;for(const entry of candidates){if(merged.has(entry.id))continue;const connected=[...merged].some(id=>{const current=annotations.get(id);return annotationGroupKey(id,current)===annotationGroupKey(entry.id,entry.item)||annotationBoundsOverlap(annotationBounds(current),annotationBounds(entry.item));});if(!connected)continue;const key=annotationGroupKey(entry.id,entry.item);for(const related of candidates)if(annotationGroupKey(related.id,related.item)===key&&!merged.has(related.id)){merged.add(related.id);changed=true;}}}if(merged.size===starting.length){$('notice').hidden=false;$('notice').textContent='No additional touching boxes or ellipses were found.';$('notice').className='good';return;}const before=capturePresentation(),groupId=`annotation-group:${Date.now()}:${Math.random().toString(16).slice(2,8)}`,color=selected.color||'#57d6bf';for(const id of merged){annotations.get(id).groupId=groupId;annotations.get(id).color=color;}renderMap();commitHistorySnapshot(before,`group ${merged.size} touching shapes`);$('notice').hidden=false;$('notice').textContent=`Grouped ${merged.size} touching shapes with one constant fill color. The pieces remain editable together.`;$('notice').className='good'; }
  function deleteSelectedAnnotation() { if(!selectedAnnotationId)return;const entries=annotationGroupEntries(),description=entries.length>1?`this grouped map shape and all ${entries.length} pieces`:'this private map annotation';if(!confirm(`Delete ${description}?`))return;const before=capturePresentation();for(const entry of entries)annotations.delete(entry.id);selectedAnnotationId=null;renderMap();commitHistorySnapshot(before,entries.length>1?'delete grouped shape':'delete annotation'); }
  function enableAnnotationRotation(handle,item,group,svg) { if(!handle)return;let before=null,active=false,entries=[],origins=null,center=null,startAngle=0;handle.onpointerdown=event=>{if(event.button!==0)return;event.preventDefault();event.stopPropagation();before=capturePresentation();entries=annotationGroupEntries(item.id);const bounds=annotationEntriesBounds(entries);center={x:(bounds.left+bounds.right)/2,y:(bounds.top+bounds.bottom)/2};origins=new Map(entries.map(entry=>[entry.id,{cx:entry.item.x+entry.item.w/2,cy:entry.item.y+entry.item.h/2,angle:normalizeAnnotationAngle(entry.item.angle)}]));const point=pointerPosition(svg,event);startAngle=Math.atan2(point.y-center.y,point.x-center.x)*180/Math.PI;active=true;handle.setPointerCapture(event.pointerId);};handle.onpointermove=event=>{if(!active)return;event.preventDefault();event.stopPropagation();const point=pointerPosition(svg,event),pointerAngle=Math.atan2(point.y-center.y,point.x-center.x)*180/Math.PI;let delta=normalizeAnnotationAngle(pointerAngle-startAngle);if(event.shiftKey)delta=Math.round(delta/15)*15;rotateAnnotationEntries(entries,origins,center,delta);refreshAnnotationTransforms(entries);$('annotationRotation').value=String(normalizeAnnotationAngle(item.angle));};const finish=event=>{if(!active)return;event.preventDefault();event.stopPropagation();if(handle.hasPointerCapture(event.pointerId))handle.releasePointerCapture(event.pointerId);if(before)commitHistorySnapshot(before,entries.length>1?'rotate grouped shape':'rotate annotation');before=null;active=false;entries=[];origins=null;center=null;renderMap();};handle.onpointerup=finish;handle.onpointercancel=finish;handle.onclick=event=>event.stopPropagation(); }
function enableAnnotationInteraction(group,handle,item,svg) { let start=null,origins=null,bounds=null,before=null,moved=false,entries=[];group.onpointerdown=event=>{if(event.button!==0||event.target===handle||event.target.classList.contains('annotation-rotate'))return;event.preventDefault();event.stopPropagation();clearEdgeSelection(false);selectedAnnotationId=item.id;selectedNodeIds.clear();selectedId=null;entries=annotationGroupEntries(item.id);if(item.type!=='label'){const ids=new Set(entries.map(entry=>entry.id));for(const attached of attachedLabelsForShapes(ids))if(!ids.has(attached.id)){ids.add(attached.id);entries.push(attached);}}document.querySelectorAll('.map-annotation').forEach(element=>element.classList.toggle('selected',annotationsShareGroup(element.dataset.annotation,item.id)));updateSelectionVisuals();updateAnnotationTools();before=capturePresentation();start=pointerPosition(svg,event);origins=new Map(entries.map(entry=>[entry.id,{x:entry.item.x,y:entry.item.y}]));bounds=annotationEntriesBounds(entries);moved=false;group.setPointerCapture(event.pointerId);};group.onpointermove=event=>{if(!start)return;event.preventDefault();event.stopPropagation();const point=pointerPosition(svg,event),anchor=origins.get(item.id),rawX=anchor.x+point.x-start.x,rawY=anchor.y+point.y-start.y,snappedX=snapCoordinate(rawX),snappedY=snapCoordinate(rawY);let dx=snappedX-anchor.x,dy=snappedY-anchor.y;dx=Math.max(10-bounds.left,Math.min(mapSize.width-10-bounds.right,dx));dy=Math.max(mapTopInset-bounds.top,Math.min(mapSize.height-10-bounds.bottom,dy));moved=moved||Math.abs(dx)>2||Math.abs(dy)>2;for(const entry of entries){const origin=origins.get(entry.id);entry.item.x=origin.x+dx;entry.item.y=origin.y+dy;}refreshAnnotationTransforms(entries);};const finish=event=>{if(!start)return;event.preventDefault();event.stopPropagation();if(group.hasPointerCapture(event.pointerId))group.releasePointerCapture(event.pointerId);const didMove=moved;if(didMove&&before)commitHistorySnapshot(before,entries.length>1?'move shape with attached text':'move annotation');start=null;origins=null;bounds=null;before=null;moved=false;entries=[];if(didMove)renderMap();else{if(annotationClickRenderTimer)clearTimeout(annotationClickRenderTimer);annotationClickRenderTimer=setTimeout(()=>{annotationClickRenderTimer=null;renderMap();},260);}};group.onpointerup=finish;group.onpointercancel=finish;group.onclick=event=>{event.stopPropagation();if(event.detail>=2){beginAnnotationTextEdit(item.id);return;}if(!selectedAnnotationId||selectedAnnotationId!==item.id)selectAnnotation(item.id);};if(!handle)return;let resizeStart=null,resizeOrigin=null,resizeBefore=null;handle.onpointerdown=event=>{if(event.button!==0)return;event.preventDefault();event.stopPropagation();resizeBefore=capturePresentation();resizeStart=pointerPosition(svg,event);resizeOrigin={w:item.w,h:item.h};handle.setPointerCapture(event.pointerId);};handle.onpointermove=event=>{if(!resizeStart)return;event.preventDefault();event.stopPropagation();const point=pointerPosition(svg,event),shape=group.querySelector('.annotation-shape'),label=group.querySelector('.annotation-text');item.w=Math.max(120,Math.min(mapSize.width-item.x-10,snapCoordinate(resizeOrigin.w+point.x-resizeStart.x)));item.h=Math.max(48,Math.min(mapSize.height-item.y-10,snapCoordinate(resizeOrigin.h+point.y-resizeStart.y)));if(item.type==='ellipse'){shape.setAttribute('cx',item.w/2);shape.setAttribute('cy',item.h/2);shape.setAttribute('rx',item.w/2);shape.setAttribute('ry',item.h/2);}else{shape.setAttribute('width',item.w);shape.setAttribute('height',item.h);}label.setAttribute('x',item.w/2);label.setAttribute('y',item.h/2+5);handle.setAttribute('x',item.w-11);handle.setAttribute('y',item.h-11);};const finishResize=event=>{if(!resizeStart)return;event.preventDefault();event.stopPropagation();if(handle.hasPointerCapture(event.pointerId))handle.releasePointerCapture(event.pointerId);if(resizeBefore)commitHistorySnapshot(resizeBefore,'resize annotation piece');resizeStart=null;resizeOrigin=null;resizeBefore=null;renderMap();};handle.onpointerup=finishResize;handle.onpointercancel=finishResize;handle.onclick=event=>event.stopPropagation(); }
  function annotationShape(item,attrs={}) { return item.type==='ellipse'?svgEl('ellipse',{cx:item.w/2,cy:item.h/2,rx:item.w/2,ry:item.h/2,...attrs}):svgEl('rect',{x:0,y:0,width:item.w,height:item.h,rx:item.type==='label'?8:12,...attrs}); }
  function renderCompositeAnnotationOutlines(svg) { const groups=new Map();for(const [id,item] of annotations){if(!item.groupId||item.type==='label')continue;if(!groups.has(item.groupId))groups.set(item.groupId,[]);groups.get(item.groupId).push({id,item});}const composites=[...groups.entries()].filter(([,entries])=>entries.length>1);if(!composites.length)return;const defs=svgEl('defs'),layers=[];composites.forEach(([groupId,entries],index)=>{const selected=editMode&&entries.some(entry=>annotationsShareGroup(entry.id,selectedAnnotationId)),radius=selected?4:2.5,fillColor=entries[0].item.color||'#57d6bf',outlineColor=selected?'#ffffff':fillColor,filterId=`annotationUnionOutline${index}`,clipId=`annotationUnionFill${index}`,filter=svgEl('filter',{id:filterId,filterUnits:'userSpaceOnUse',x:-20,y:-20,width:mapSize.width+40,height:mapSize.height+40,'color-interpolation-filters':'sRGB'}),clip=svgEl('clipPath',{id:clipId,clipPathUnits:'userSpaceOnUse'}),dilated=svgEl('feMorphology',{in:'SourceAlpha',operator:'dilate',radius,result:'dilated'}),outside=svgEl('feComposite',{in:'dilated',in2:'SourceAlpha',operator:'out',result:'outside'}),flood=svgEl('feFlood',{'flood-color':outlineColor,result:'outlineColor'}),colored=svgEl('feComposite',{in:'outlineColor',in2:'outside',operator:'in'}),fill=svgEl('rect',{x:0,y:0,width:mapSize.width,height:mapSize.height,fill:fillColor,'fill-opacity':.11,'clip-path':`url(#${clipId})`,class:'composite-annotation-fill'}),outline=svgEl('g',{class:`composite-annotation-outline${selected?' selected':''}`,'data-annotation-group':groupId,filter:`url(#${filterId})`});filter.append(dilated,outside,flood,colored);for(const entry of entries){const shape=annotationShape(entry.item,{transform:annotationTransform(entry.item),fill:'#fff',stroke:'none'});clip.append(shape.cloneNode(true));outline.append(shape);}defs.append(filter,clip);layers.push(fill,outline);});svg.append(defs,...layers); }
  function renderAnnotations(svg) { renderCompositeAnnotationOutlines(svg);for(const [id,item] of annotations){item.id=id;item.angle=normalizeAnnotationAngle(item.angle);const groupedSelected=editMode&&annotationsShareGroup(id,selectedAnnotationId),active=editMode&&id===selectedAnnotationId,group=svgEl('g',{class:`map-annotation ${item.type==='label'?'label':'region'}${item.groupId?' grouped':''}${groupedSelected?' selected':''}`,'data-annotation':id,tabindex:'0',role:'button','aria-label':`${annotationTypeLabel(item.type)} annotation ${item.text||''}${item.groupId?' grouped':''}`,'aria-description':'Double-click to edit annotation text',transform:annotationTransform(item)}),shape=annotationShape(item,{class:'annotation-shape',fill:item.color,stroke:item.groupId?'none':item.color}),text=svgEl('text',{x:item.w/2,y:item.h/2+5,class:'annotation-text','text-anchor':'middle'}),tip=svgEl('title');text.textContent=short(item.text||annotationTypeLabel(item.type),Math.max(12,Math.floor((item.w-24)/7)));tip.textContent=`${item.text||annotationTypeLabel(item.type)} · Double-click to edit${item.angle?` · ${item.angle}°`:''}${item.groupId?' · grouped shape':''}`;group.append(shape,text,tip);const handle=active?svgEl('rect',{x:item.w-11,y:item.h-11,width:11,height:11,rx:2,class:'annotation-resize'}):null,rotateLine=active?svgEl('line',{x1:item.w/2,y1:0,x2:item.w/2,y2:-28,class:'annotation-rotate-line'}):null,rotateHandle=active?svgEl('circle',{cx:item.w/2,cy:-28,r:8,class:'annotation-rotate'}):null;if(handle)group.append(handle);if(rotateLine)group.append(rotateLine);if(rotateHandle)group.append(rotateHandle);group.ondblclick=event=>{event.preventDefault();event.stopPropagation();beginAnnotationTextEdit(id);};if(editMode){group.onkeydown=event=>{if(event.key==='Enter'||event.key===' '){event.preventDefault();beginAnnotationTextEdit(id);}};enableAnnotationInteraction(group,handle,item,svg);enableAnnotationRotation(rotateHandle,item,group,svg);}svg.append(group);}updateAnnotationTools(); }
  function updateSelectionVisuals() { focusMapLines();for(const [id,element] of currentNodeElements){element.classList.toggle('selected',selectedNodeIds.has(id));element.classList.toggle('locked',lockedNodeIds.has(id));}const status=$('selectionStatus'),tools=$('selectionTools');status.hidden=selectedNodeIds.size<2;status.textContent=selectedNodeIds.size>1?`${selectedNodeIds.size} selected`:'';tools.hidden=!selectedNodeIds.size;if(selectedNodeIds.size){const allLocked=[...selectedNodeIds].every(id=>lockedNodeIds.has(id));$('toggleSelectionLock').textContent=allLocked?'Unlock':'Lock';}updateHistoryButtons();renderMinimap(); }
  function selectionBranchIds(id) { const node=viewNodes.get(id),individual=(node?.kind==='subnet'||node?.kind==='subnet_group')&&endpointModes.get(id)==='individual';if(!individual)return[id];return[id,...(groupHosts.get(id)||[]).map(host=>host.id)].filter(nodeId=>currentPositions.has(nodeId)); }
  function selectMapNode(id,additive=false,preserveGroup=false) { clearEdgeSelection(false);clearAnnotationSelection(false);if(additive&&editMode){const targets=selectionBranchIds(id),remove=targets.every(target=>selectedNodeIds.has(target));for(const target of targets)if(remove)selectedNodeIds.delete(target);else selectedNodeIds.add(target);}else if(!(preserveGroup&&editMode&&selectedNodeIds.has(id)&&selectedNodeIds.size>1)){selectedNodeIds.clear();selectedNodeIds.add(id);}if(selectedNodeIds.has(id))selectedId=id;else selectedId=[...selectedNodeIds].at(-1)||null;parkingFocusId=selectedId;updateSelectionVisuals();renderParkingLot(parkingView);if(selectedId&&viewNodes.has(selectedId))showDetails(viewNodes.get(selectedId));else emptyDetails(); }
  function clearMapSelection(clearEdge=true) { selectedNodeIds.clear();selectedId=null;parkingFocusId=null;if(clearEdge)clearEdgeSelection(false);clearAnnotationSelection(false);updateSelectionVisuals();renderParkingLot(parkingView);emptyDetails(); }
function enableNodeDrag(group,node,pos,positions,edgeVisuals,svg,width,height) {
  if(!editMode)return;
  const canvas=$('mapCanvas');let pointer=null,start=null,origins=null,dragIds=[],annotationIds=[],annotationOrigins=null,moved=false,latestClient=null,panFrame=null,historySnapshot=null;
  const moveNodes=(clientX,clientY)=>{
    const point=pointerClientPosition(svg,clientX,clientY),rawDx=point.x-start.x,rawDy=point.y-start.y;
    if(!moved&&Math.abs(rawDx)<=3&&Math.abs(rawDy)<=3)return;
    if(!moved&&lineGroups.length){
      // Detach temporary shared geometry while dragging. Recompute once on drop.
      for(const g of lineGroups){g.stem?.remove();g.badge.remove()}
      lineGroups=[];sharedEnds.clear();
      for(const item of edgeVisuals)updateEdgeGeometry(item,positions);
    }
    moved=true;
    let minDx=-Infinity,maxDx=Infinity,minDy=-Infinity,maxDy=Infinity;
    for(const id of dragIds){const origin=origins.get(id),item=positions.get(id);minDx=Math.max(minDx,10-origin.x);maxDx=Math.min(maxDx,width-item.w-10-origin.x);minDy=Math.max(minDy,mapTopInset-origin.y);maxDy=Math.min(maxDy,height-item.h-10-origin.y);}
    for(const id of annotationIds){const item=annotations.get(id),origin=annotationOrigins.get(id);if(!item||!origin)continue;const bounds=annotationBounds({...item,x:origin.x,y:origin.y});minDx=Math.max(minDx,10-bounds.left);maxDx=Math.min(maxDx,width-10-bounds.right);minDy=Math.max(minDy,mapTopInset-bounds.top);maxDy=Math.min(maxDy,height-10-bounds.bottom);}
    let dx=Math.max(minDx,Math.min(maxDx,rawDx)),dy=Math.max(minDy,Math.min(maxDy,rawDy));
    if(gridSize&&dragIds.length){const anchor=origins.get(dragIds[0]);dx=Math.max(minDx,Math.min(maxDx,Math.round((anchor.x+dx)/gridSize)*gridSize-anchor.x));dy=Math.max(minDy,Math.min(maxDy,Math.round((anchor.y+dy)/gridSize)*gridSize-anchor.y));}
    for(const id of dragIds){const origin=origins.get(id),item=positions.get(id);item.x=origin.x+dx;item.y=origin.y+dy;delete item.expansionAnchor;manualPositions.set(id,{x:item.x,y:item.y});currentNodeElements.get(id)?.setAttribute('transform',`translate(${item.x} ${item.y})`);}
    for(const id of dragIds){
      const box=positions.get(id);
      updateGatewayFrame(id,positions);
      manualCards.updateLinks(id,box.x+box.w/2,box.y+box.h/2);
    }
    moveFollowerAnnotations(annotationIds,annotationOrigins,dx,dy);
    const changed=new Set(dragIds);for(const item of edgeVisuals)if(changed.has(item.edge.source)||changed.has(item.edge.target)){item.plan=null;updateEdgeGeometry(item,positions);}resolveEndpointLabelCollisions(edgeVisuals,positions);updateWanUplinkGeometry();renderMinimap();
  };
  const autoPanDrag=()=>{
    if(!group.isConnected){finish({pointerId:pointer,type:'pointercancel'});return}
    if(!start||!latestClient||!moved){panFrame=null;return}
    const rect=canvas.getBoundingClientRect(),panX=edgePanVelocity(latestClient.x,rect.left,rect.right),panY=edgePanVelocity(latestClient.y,rect.top,rect.bottom),beforeX=canvas.scrollLeft,beforeY=canvas.scrollTop;canvas.scrollLeft+=panX;canvas.scrollTop+=panY;if(canvas.scrollLeft!==beforeX||canvas.scrollTop!==beforeY)moveNodes(latestClient.x,latestClient.y);panFrame=requestAnimationFrame(autoPanDrag);};
  // Selection can resize the canvas. Leave it unchanged until the pointer is released.
  group.onpointerdown=event=>{if(start||event.button!==0||event.shiftKey||lockedNodeIds.has(node.id))return;event.preventDefault();dragIds=expandGatewayCompanions(selectedNodeIds.has(node.id)?[...selectedNodeIds]:[node.id]).filter(id=>positions.has(id));if(!dragIds.length||lockedMovement(dragIds))return;historySnapshot=capturePresentation();origins=new Map(dragIds.map(id=>{const item=positions.get(id);return[id,{x:item.x,y:item.y}];}));annotationIds=annotationFollowersForNodeMove(dragIds,positions);annotationOrigins=new Map(annotationIds.map(id=>{const item=annotations.get(id);return[id,{x:item.x,y:item.y}];}));start=pointerPosition(svg,event);latestClient={x:event.clientX,y:event.clientY};moved=false;for(const id of dragIds)currentNodeElements.get(id)?.classList.add('dragging');pointer=event.pointerId;group.setPointerCapture(pointer);};
  group.onpointermove=event=>{
    if(!start||event.pointerId!==pointer)return;
    latestClient={x:event.clientX,y:event.clientY};
    moveNodes(event.clientX,event.clientY);
    if(moved&&panFrame===null)panFrame=requestAnimationFrame(autoPanDrag);
  };
  const finish=event=>{
    if(!start||event.pointerId!==pointer)return;
    if(panFrame!==null)cancelAnimationFrame(panFrame);
    panFrame=null;pointer=null;start=null;
    for(const id of dragIds)currentNodeElements.get(id)?.classList.remove('dragging');
    group.dataset.dragged=moved?'true':'false';
    if(moved&&historySnapshot)commitHistorySnapshot(historySnapshot,dragIds.length>1?'group move':'node move');
    origins=null;dragIds=[];annotationIds=[];annotationOrigins=null;latestClient=null;historySnapshot=null;
    if(group.hasPointerCapture(event.pointerId))group.releasePointerCapture(event.pointerId);
    if(moved&&group.isConnected){
      renderMap();
      if(event.type==='pointerup')selectMapNode(node.id,false,true);
    }
  };
  group.onpointerup=finish;group.onpointercancel=finish;group.onlostpointercapture=finish;
}
const missionRoleCodes=new Map([
  ['directory_controller','DC'],['dns_server','DNS'],['ntp_server','NTP'],['dhcp_server','DHCP'],
  ['default_gateway','GW'],['web_proxy','Proxy'],['web_application_server','Web/App'],
  ['file_server','File'],['mail_server','Mail'],['database_server','DB'],['vpn_gateway','VPN'],
  ['pki_server','PKI'],['log_server','Log'],['network_management_server','NMS'],
  ['virtualization_manager','VM Mgr'],['backup_server','Backup']
]);
function missionRoleBadge(declarations){
  const roles=new Map();
  for(const role of declarations||[]){
    const name=role.role_label?.trim();
    if(!name)continue;
    const known=missionRoleCodes.has(role.role_key);
    const key=known?role.role_key:'other:'+name.toLowerCase();
    if(!roles.has(key)){
      const chars=Array.from(name);
      const code=known?missionRoleCodes.get(key):chars.length>8?chars.slice(0,7).join('').trimEnd()+'…':name;
      roles.set(key,{name,code});
    }
  }
  if(!roles.size)return null;
  // Count distinct roles, even when several hosts in a subnet share one.
  const items=[...roles.values()];
  let text;
  for(let count=Math.min(items.length,3);count>=1;count--){
    text=items.slice(0,count).map(r=>r.code).join(' · ')+(count<items.length?' +'+(items.length-count):'');
    if(text.length<=14)break;
  }
  const detail='Mission Partner Identified · '+items.map(r=>r.code+' — '+r.name).join(', ');
  return {text,detail,width:text.length*7+8};
}
function appendMissionBadge(group,badge,x,y,grouped=false,center=false){
  const marker=svgEl('text',{x,y,class:grouped?'group-mission-role-marker':'mission-role-marker','text-anchor':center?'middle':'end'});
  marker.textContent=badge.text;
  group.append(marker);
  group.setAttribute('aria-label',group.getAttribute('aria-label')+' · '+badge.detail);
  let tip=group.querySelector(':scope > title');
  if(!tip){tip=svgEl('title');group.prepend(tip);}
  tip.textContent=badge.detail+(tip.textContent?' · '+tip.textContent:'');
}
function appendGroupedHost(group,node,host,x,y,columnWidth){
  const badge=host.mission_partner_identified&&missionRoleBadge(host.mission_special_roles),
    row=svgEl('g',{class:`group-host-row os-${endpointOsFamily(host)}${host.os_inference?' os-inferred':''}${host.id===selectedId?' selected':''}${badge?' mission-special':''}`,tabindex:'0',role:'button','aria-label':`Host ${endpointRowLabel(host,node.endpoint_sort)}`,'data-group-host':host.id}),
    rowRect=svgEl('rect',{x:x-3,y:y-14,width:columnWidth-14,height:19}),
    rowText=svgEl('text',{x:x+4,y,class:'group-host-text'}),
    rowTip=svgEl('title');rowText.textContent=short(endpointRowLabel(host,node.endpoint_sort),Math.max(6,Math.floor((columnWidth-28-(badge?.width||0))/7.3)));rowTip.textContent=osInferenceTitle(host);
  row.append(rowRect,rowText,rowTip);
  globalThis.NCTQuick?.bind(row,host.ip,mapNodeScope(host),mapDisplayScopes.get(host.scope_id),(x,y)=>showContextMenu(node.id,x,y));
  if(badge)appendMissionBadge(row,badge,x+columnWidth-22,y,true);
  row.onpointerdown=event=>event.stopPropagation();
  row.onclick=event=>{event.stopPropagation();activateGroupedHost(host.id);};
  row.onkeydown=event=>{if(event.key==='Enter'||event.key===' '){event.preventDefault();event.stopPropagation();activateGroupedHost(host.id);}};
  group.append(row);
}
function enableGroupedResize(group,node,pos,positions,edgeVisuals,svg,box) { if(!editMode||positionLocked(node.id)||pos.groupedLayout?.compact)return;const handle=svgEl('rect',{x:pos.w-14,y:pos.h-14,width:12,height:12,class:'group-resize-handle'}),tip=svgEl('title');tip.textContent='Drag to resize this grouped endpoint box';handle.append(tip);group.append(handle);let start=null,origin=null,next=null,historySnapshot=null;handle.onpointerdown=event=>{if(event.button!==0||lockedNodeIds.has(node.id))return;event.preventDefault();event.stopPropagation();historySnapshot=capturePresentation();start=pointerPosition(svg,event);origin={w:pos.w,h:pos.h};next={...origin};handle.setPointerCapture(event.pointerId);};handle.onpointermove=event=>{if(!start)return;event.preventDefault();event.stopPropagation();const point=pointerPosition(svg,event),minimumHeight=104;next={w:Math.max(304,Math.min(1162,origin.w+point.x-start.x)),h:Math.max(minimumHeight,Math.min(1200,origin.h+point.y-start.y))};pos.w=next.w;pos.h=next.h;box.setAttribute('width',next.w);box.setAttribute('height',next.h);handle.setAttribute('x',next.w-14);handle.setAttribute('y',next.h-14);for(const item of edgeVisuals)if(item.edge.source===node.id||item.edge.target===node.id){item.plan=null;updateEdgeGeometry(item,positions);}};const finish=event=>{if(!start)return;event.preventDefault();event.stopPropagation();if(handle.hasPointerCapture(event.pointerId))handle.releasePointerCapture(event.pointerId);groupedSizes.set(node.id,{w:next.w,h:next.h});manualPositions.set(node.id,boardAnchor(pos));if(historySnapshot)commitHistorySnapshot(historySnapshot,'group resize');start=null;origin=null;next=null;historySnapshot=null;renderMap();};handle.onpointerup=finish;handle.onpointercancel=finish;handle.onclick=event=>event.stopPropagation(); }
function endpointStyle(id) { return endpointStyles.get(id)||'grouped'; }
function snapUnlockedPositions(){
  for(const [id,box] of currentPositions){
    if(positionLocked(id))continue;
    const anchor=box.expansionAnchor||box;
    manualPositions.set(id,{x:Math.max(10,snapCoordinate(anchor.x)),y:Math.max(mapTopInset,snapCoordinate(anchor.y))});
  }
}
function clearUnlockedManualPositions(ids=manualPositions.keys()) {
  for(const id of ids)if(!positionLocked(id))manualPositions.delete(id);
}
function refreshGroupPresentation(id) { if(shortcutGroup===id)shortcutGroup=null;groupScrollRows.delete(id);renderMap();const node=viewNodes.get(id);if(node&&!inspectedEdgeId)showDetails(node); }
function setGroupStyle(id,style) { if(style!=='individual'&&style!=='grouped')return;const before=capturePresentation();endpointStyles.set(id,style);if(endpointModes.has(id))endpointModes.set(id,style);refreshGroupPresentation(id);commitHistorySnapshot(before,'endpoint view'); }
function toggleGroupVisibility(id) { const before=capturePresentation();if(endpointModes.has(id))endpointModes.delete(id);else endpointModes.set(id,endpointStyle(id));refreshGroupPresentation(id);commitHistorySnapshot(before,'endpoint visibility'); }
function appendEndpointNodeControls(group,node,pos) { if(!Number(node.host_count||0))return;const active=endpointModes.has(node.id),style=endpointStyle(node.id),buttonWidth=(pos.w-32)/2,controls=[{x:12,label:`View: ${style==='grouped'?'Grouped':'Individual'}`,aria:`Switch ${node.label} to ${style==='grouped'?'individual':'grouped'} endpoint view`,action:()=>setGroupStyle(node.id,style==='grouped'?'individual':'grouped')},{x:20+buttonWidth,label:active?'Collapse':'Expand',aria:`${active?'Collapse':'Expand'} endpoints for ${node.label}`,action:()=>toggleGroupVisibility(node.id)}];for(const control of controls){const item=svgEl('g',{class:'endpoint-node-control',tabindex:'0',role:'button','aria-label':control.aria}),background=svgEl('rect',{x:control.x,y:52,width:buttonWidth,height:24,class:'endpoint-control-bg'}),text=svgEl('text',{x:control.x+buttonWidth/2,y:68,class:'endpoint-control-text','text-anchor':'middle'});text.textContent=control.label;item.append(background,text);item.onpointerdown=event=>event.stopPropagation();item.onclick=event=>{event.stopPropagation();control.action();};item.onkeydown=event=>{if(event.key==='Enter'||event.key===' '){event.preventDefault();event.stopPropagation();control.action();}};group.append(item);} }
function zoomDetailLevel() { return zoomLevel<.35?'overview':zoomLevel<.7?'summary':zoomLevel<=1.1?'full':'evidence'; }
function updateZoomDetailLevel() { const svg=$('map'),level=zoomDetailLevel(),labels={overview:'Overview',summary:'Summary',full:'Full detail',evidence:'Evidence detail'};svg.classList.remove('lod-overview','lod-summary','lod-full','lod-evidence');svg.classList.add(`lod-${level}`);$('detailLevel').textContent=labels[level]; }
function nodeZoomDetail(node) { const services=(node.services||[]).length,sources=(node.sources||[]).length,macs=(node.mac_observations||[]).length,interfaces=(node.interfaces||[]).length;if(node.kind==='subnet'||node.kind==='subnet_group')return `${Number(node.host_count||0)} endpoints · ${Number(node.infrastructure_count||0)} devices · ${sources} sources`;if(node.kind==='device'||node.kind==='gateway')return `${interfaces} interfaces · ${macs} MAC observations · ${sources} sources`;return `${displayOs(node)} · ${services} open services · ${macs} MAC observations`; }
function applyZoom() { const svg=$('map'),canvas=$('mapCanvas'),renderedWidth=Math.round(mapSize.width*zoomLevel),renderedHeight=Math.round(mapSize.height*zoomLevel);svg.style.width=`${renderedWidth}px`;svg.style.height=`${renderedHeight}px`;$('zoomValue').textContent=`${Math.round(zoomLevel*100)}%`;updateZoomDetailLevel();requestAnimationFrame(()=>{canvas.classList.toggle('map-centered-x',renderedWidth<=canvas.clientWidth);canvas.classList.toggle('map-centered-y',renderedHeight<=canvas.clientHeight);updateMinimapViewport();updateWanUplinkGeometry();}); }
let autoFitMap=true,fitCeiling=1;
// A scroll container cannot scroll to negative coordinates. Give the
// drawing just enough room on either side to center the requested point.
// Keep this viewport padding out of saved positions and exported SVGs.
function alignMapPoint(x,y,point){
  const canvas=$('mapCanvas');
  canvas.classList.add('fit-content');
  const bounds=currentContentBounds();
  const dx=(mapSize.width-2*bounds.x-bounds.width)*zoomLevel;
  const dy=(mapSize.height-2*bounds.y-bounds.height)*zoomLevel;
  for(let pass=0;pass<2;pass++){
    const w=canvas.clientWidth,h=canvas.clientHeight;
    const px=point?.x??w/2,py=point?.y??h/2;
    // Balance unused board space without translating saved or locked nodes.
    const left=Math.max(0,dx,px-x),top=Math.max(0,dy,py-y);
    const right=Math.max(0,-dx,w-px+x-Math.round(mapSize.width*zoomLevel));
    const bottom=Math.max(0,-dy,h-py+y-Math.round(mapSize.height*zoomLevel));
    canvas.mapInsetRight=right;canvas.mapInsetBottom=bottom;
    canvas.style.setProperty('--fit-gutter',[top,right,bottom,left].map(n=>n+'px').join(' '));
    canvas.mapInsetX=left;canvas.mapInsetY=top;
    canvas.scrollLeft=x+left-px;canvas.scrollTop=y+top-py;
    if(w===canvas.clientWidth&&h===canvas.clientHeight)break;
  }
  updateMinimapViewport();updateWanUplinkGeometry();
}
function setZoom(value,anchor=null) {
  autoFitMap=false;
  const canvas=$('mapCanvas'),point=anchor||{x:canvas.clientWidth/2,y:canvas.clientHeight/2};
  const contentX=(canvas.scrollLeft+point.x-(canvas.mapInsetX||0))/zoomLevel;
  const contentY=(canvas.scrollTop+point.y-(canvas.mapInsetY||0))/zoomLevel;
  zoomLevel=Math.max(.12,Math.min(2.5,Math.round(value*100)/100));
  applyZoom();alignMapPoint(contentX*zoomLevel,contentY*zoomLevel,point);
}
function centerMap() {
  // Reset zoom should keep the objects centered, just as Fit does.
  const bounds=currentContentBounds();
  alignMapPoint((bounds.x+bounds.width/2)*zoomLevel,(bounds.y+bounds.height/2)*zoomLevel);
}
function visibleManualCards(){
  const filter=$('mapScopeFilter').value;
  return [...manualDevices.values()].filter(card=>!filter||card.scope===filter)
    .map(card=>({x:card.x,y:card.y,w:236,h:88}));
}
  function currentContentBounds() { const boxes=[...currentPositions.values(),...annotations.values(),...visibleManualCards()];if(!boxes.length)return{x:0,y:0,width:mapSize.width,height:mapSize.height};const left=Math.min(...boxes.map(box=>box.x)),top=Math.min(...boxes.map(box=>box.y)),right=Math.max(...boxes.map(box=>box.x+box.w)),bottom=Math.max(...boxes.map(box=>box.y+box.h));return{x:left,y:top,width:Math.max(right-left,1),height:Math.max(bottom-top,1)}; }
function boundsForIds(ids) { const boxes=ids.map(id=>currentPositions.get(id)).filter(Boolean);if(!boxes.length)return null;const left=Math.min(...boxes.map(box=>box.x)),top=Math.min(...boxes.map(box=>box.y)),right=Math.max(...boxes.map(box=>box.x+box.w)),bottom=Math.max(...boxes.map(box=>box.y+box.h));return{x:left,y:top,width:Math.max(right-left,1),height:Math.max(bottom-top,1)}; }
function fitBounds(bounds,maximum=1,followResize=true) {
  if(!bounds)return;
  autoFitMap=followResize;
  fitCeiling=maximum;
  const canvas=$('mapCanvas');
  if(!canvas.clientWidth||!canvas.clientHeight)return;
  const padding=Math.min(70,canvas.clientWidth*.06,canvas.clientHeight*.08);
  const availableWidth=Math.max(canvas.clientWidth-22,1),availableHeight=Math.max(canvas.clientHeight-22,1);
  const targetWidth=bounds.width+padding*2,targetHeight=bounds.height+padding*2;
  zoomLevel=Math.max(.12,Math.min(maximum,availableWidth/targetWidth,availableHeight/targetHeight));
  applyZoom();
  alignMapPoint((bounds.x+bounds.width/2)*zoomLevel,(bounds.y+bounds.height/2)*zoomLevel);
}
function fitMap() { fitBounds(currentContentBounds(),1); }
function fitWorkspace() { fitBounds({x:0,y:0,width:mapSize.width,height:mapSize.height},1,false); }
function fitSelectedNodes() { fitBounds(boundsForIds([...selectedNodeIds]),1.4,false); }
function focusMapNode(id) { const box=currentPositions.get(id);if(!box)return;selectMapNode(id,false);if(zoomLevel<.7)setZoom(.7);requestAnimationFrame(()=>{const canvas=$('mapCanvas');canvas.scrollLeft=(canvas.mapInsetX||0)+(box.x+box.w/2)*zoomLevel-canvas.clientWidth/2;canvas.scrollTop=(canvas.mapInsetY||0)+(box.y+box.h/2)*zoomLevel-canvas.clientHeight/2;}); }
function movableSelection() { return [...selectedNodeIds].filter(id=>currentPositions.has(id)&&!positionLocked(id)); }
function snapCoordinate(value,bypass=false) { return gridSize&&!bypass?Math.round(value/gridSize)*gridSize:value; }
  function storeNodePosition(id,x,y,bypassSnap=false) { const box=currentPositions.get(id);if(!box)return;manualPositions.set(id,{x:Math.max(10,Math.min(mapSize.width-box.w-10,snapCoordinate(x,bypassSnap))),y:Math.max(mapTopInset,Math.min(mapSize.height-box.h-10,snapCoordinate(y,bypassSnap)))}); }
function ensureLockedNodePositions(positions=currentPositions) { for(const id of lockedNodeIds){if(manualPositions.has(id))continue;const box=positions.get(id);if(box)manualPositions.set(id,{x:box.x,y:box.y});} }
function preserveLockedNodePositions() { for(const id of lockedNodeIds){const box=currentPositions.get(id);if(box)manualPositions.set(id,{x:box.x,y:box.y});} }
function toggleSelectedLocks() { if(!selectedNodeIds.size)return;const before=capturePresentation(),unlock=[...selectedNodeIds].every(id=>lockedNodeIds.has(id));for(const id of selectedNodeIds){if(unlock)lockedNodeIds.delete(id);else{lockedNodeIds.add(id);const box=currentPositions.get(id);if(box)manualPositions.set(id,boardAnchor(box));}}protectLockedLayout=lockedNodeIds.size>0;if(protectLockedLayout){layoutBaselineNodeIds.clear();for(const id of topologyParkingUnitIds())layoutBaselineNodeIds.add(id);}renderMap();commitHistorySnapshot(before,unlock?'unlock selection':'lock selection'); }
function hideMapObjects(ids) { const targets=[...new Set(ids)].filter(id=>viewNodes.has(id)&&!hiddenNodeIds.has(id));if(!targets.length)return;const before=capturePresentation();for(const id of targets){hiddenNodeIds.add(id);selectedNodeIds.delete(id);}if(selectedId&&hiddenNodeIds.has(selectedId))selectedId=[...selectedNodeIds].at(-1)||null;renderMap();if(selectedId&&viewNodes.has(selectedId))showDetails(viewNodes.get(selectedId));else emptyDetails();commitHistorySnapshot(before,targets.length===1?'hide object':`hide ${targets.length} objects`); }
function restoreHiddenObjects(ids) { const targets=[...new Set(ids)].filter(id=>hiddenNodeIds.has(id));if(!targets.length)return;const before=capturePresentation();for(const id of targets)hiddenNodeIds.delete(id);renderMap();commitHistorySnapshot(before,targets.length===1?'restore object':`restore ${targets.length} objects`); }
function restoreAllHiddenObjects() { restoreHiddenObjects([...hiddenNodeIds]); }
function wanInterfaceLabel(iface,index) { const addresses=(iface.addresses||[]).length?iface.addresses.join(', '):(iface.address||'No address'),name=iface.name||`Interface ${index+1}`;return [name,iface.zone,addresses].filter(Boolean).join(' · '); }
function wanInterfaces(node) { const interfaces=node.interfaces||[];return interfaces.length?interfaces:[{name:'Device uplink',address:node.address||node.ip||(node.addresses||[])[0]||''}]; }
function suggestedWanInterface(node) { const interfaces=wanInterfaces(node),match=interfaces.findIndex(iface=>/(wan|outside|internet|uplink|external)/i.test([iface.name,iface.zone,iface.description].filter(Boolean).join(' ')));return match>=0?match:0; }
function externalWanAttachmentId(id) { if(!id||!externalWanGatewayIds.has(id)||!topology||currentPositions.has(id))return id;const nodesById=new Map(topology.nodes.map(node=>[node.id,node])),candidates=new Map(),relationPriority={next_hop:0,arp_neighbor:1,topology_neighbor:2,transit_segment:3,subnet_membership:8};const add=(candidate,priority)=>{if(!candidate||candidate===id||!currentPositions.has(candidate))return;const current=candidates.get(candidate);if(current===undefined||priority<current)candidates.set(candidate,priority);};for(const edge of topology.edges){if(edge.source!==id&&edge.target!==id)continue;const otherId=edge.source===id?edge.target:edge.source,other=nodesById.get(otherId),priority=relationPriority[edge.relation]??5;if(other?.kind==='interface'){const owner=topology.edges.find(item=>item.relation==='owns_interface'&&item.target===otherId)?.source||other.device_id;add(owner,priority);}else add(otherId,priority);}return [...candidates].sort((a,b)=>a[1]-b[1]||String(a[0]).localeCompare(String(b[0])))[0]?.[0]||null; }
function wanUplinkSourceId() { return wanAnchor?externalWanAttachmentId(wanAnchor.nodeId):null; }
function updateWanBoundaryMarker() { const rail=$('wanBoundaryRail'),marker=$('wanBoundaryMarker'),label=$('wanBoundaryInterface'),title=marker?.querySelector('strong'),externalPortal=Boolean(wanAnchor&&externalWanGatewayId===wanAnchor.nodeId&&wanGatewayPresentation==='portal'),active=Boolean(wanAnchor&&!externalPortal&&!hiddenNodeIds.has(wanAnchor.nodeId)&&!parkedNodeIds.has(wanAnchor.nodeId));if(!rail||!marker)return;rail.hidden=!active;marker.hidden=!active;if(!active)return;const node=viewNodes.get(wanAnchor.nodeId);if(title)title.textContent='WAN';label.textContent=wanAnchor.label||'Selected outside interface';marker.title=`External network path through ${node?.label||wanAnchor.label||'the selected interface'}`; }
function updateWanUplinkGeometry() { if(!wanUplinkElement||!wanAnchor)return;const sourceId=wanUplinkSourceId(),pos=currentPositions.get(sourceId),canvas=$('mapCanvas'),svg=$('map'),marker=$('wanBoundaryMarker'),rail=$('wanBoundaryRail');if(!pos||!canvas||!svg||!marker||!rail){if(rail)rail.hidden=true;return;}const canvasRect=canvas.getBoundingClientRect(),svgRect=svg.getBoundingClientRect(),originX=svgRect.left-canvasRect.left,originY=svgRect.top-canvasRect.top,left=originX+pos.x*zoomLevel,top=originY+pos.y*zoomLevel,right=left+pos.w*zoomLevel,bottom=top+pos.h*zoomLevel,query=$('search').value.trim(),isolated=isolateMatches&&query&&!searchMatches.includes(sourceId),deviceVisible=!isolated&&right>0&&left<canvas.clientWidth&&bottom>0&&top<canvas.clientHeight;rail.hidden=!deviceVisible;wanUplinkElement.style.display=deviceVisible?'':'none';if(wanUplinkTerminal)wanUplinkTerminal.style.display=deviceVisible?'':'none';if(!deviceVisible)return;const sourceX=pos.x+pos.w/2,sourceY=pos.y,halfMarker=Math.min(marker.offsetWidth/2,Math.max(0,canvas.clientWidth/2-8)),idealScreenX=originX+sourceX*zoomLevel,targetScreenX=Math.max(halfMarker+8,Math.min(canvas.clientWidth-halfMarker-8,idealScreenX)),targetX=(targetScreenX-originX)/zoomLevel,targetY=Math.max(0,(Math.max(2,originY)-originY)/zoomLevel),bendY=targetY+(sourceY-targetY)*.42;marker.style.left=`${targetScreenX}px`;wanUplinkElement.setAttribute('d',`M ${sourceX} ${sourceY} C ${sourceX} ${bendY}, ${targetX} ${bendY}, ${targetX} ${targetY}`);wanUplinkTerminal?.setAttribute('cx',targetX);wanUplinkTerminal?.setAttribute('cy',targetY+2); }
function setWanAnchor(id,interfaceIndex) { const node=viewNodes.get(id),box=currentPositions.get(id);if(!node||!box)return;const before=capturePresentation(),interfaces=wanInterfaces(node),index=Math.max(0,Math.min(interfaces.length-1,Number(interfaceIndex)||0));for(const target of expandGatewayCompanions([id]))parkedNodeIds.delete(target);wanAnchor={nodeId:id,interfaceIndex:index,label:wanInterfaceLabel(interfaces[index],index)};lockedNodeIds.add(id);storeNodePosition(id,(mapSize.width-box.w)/2,mapTopInset+22);renderMap();selectMapNode(id,false);commitHistorySnapshot(before,'set WAN anchor'); }
function clearWanAnchor() { if(!wanAnchor)return;const before=capturePresentation(),id=wanAnchor.nodeId;wanAnchor=null;lockedNodeIds.delete(id);renderMap();commitHistorySnapshot(before,'clear WAN anchor'); }
function applyExternalGatewaySemantics(semantic) { const gateways=(semantic?.gateways?.length?semantic.gateways:(semantic?.gateway?[{...semantic.gateway,slot:'primary'}]:[])).slice(0,2);externalWanGateways=gateways;externalWanGatewayIds.clear();for(const gateway of gateways)externalWanGatewayIds.add(gateway.node_id);const primary=gateways.find(item=>item.slot!=='secondary')||null,secondary=gateways.find(item=>item.slot==='secondary')||null;externalWanGatewayId=primary?.node_id||null;const anchorFor=gateway=>{if(!gateway)return null;const node=(topology?.nodes||[]).find(item=>item.id===gateway.node_id),interfaces=wanInterfaces(node||{}),interfaceIndex=Math.max(0,interfaces.findIndex(item=>String(item.name||'')===String(gateway.interface_name||'')));return{nodeId:gateway.node_id,interfaceIndex,label:wanInterfaceLabel(interfaces[interfaceIndex]||{},interfaceIndex)};};wanAnchor=anchorFor(primary);secondaryWanAnchor=anchorFor(secondary);for(const gateway of gateways){lockedNodeIds.add(gateway.node_id);hiddenNodeIds.delete(gateway.node_id);parkedNodeIds.delete(gateway.node_id);}$('wanReadinessNotice').hidden=Boolean(gateways.length||semantic?.air_gapped); }
async function setExternalWanGateway(id,interfaceIndex,slot='primary') { const node=viewNodes.get(id);if(!node)return;const interfaces=wanInterfaces(node),index=Math.max(0,Math.min(interfaces.length-1,Number(interfaceIndex)||0)),selectedInterface=interfaces[index]||{};try{const response=await fetch('/api/network-semantics/external-wan-gateway',{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({node_id:id,device_name:node.label||node.hostname||'',device_address:node.ip||node.address||'',interface_name:selectedInterface.name||'',slot})}),data=await response.json();if(!response.ok)throw new Error(data.detail||'External WAN gateway could not be saved');for(const target of expandGatewayCompanions([id]))parkedNodeIds.delete(target);applyExternalGatewaySemantics(data);renderMap();selectMapNode(id,false);$('notice').textContent=slot==='primary'?`${node.label||id} is now the primary External WAN gateway used by Reach.`:`${node.label||id} is now the secondary External WAN gateway.`;$('notice').className='good';}catch(error){$('notice').textContent=error.message;$('notice').className='bad';} }
async function clearExternalWanGateway(slot='primary') { const gateway=externalWanGateways.find(item=>(item.slot||'primary')===slot);if(!gateway)return;const id=gateway.node_id;try{const response=await fetch(`/api/network-semantics/external-wan-gateway?slot=${encodeURIComponent(slot)}`,{method:'DELETE'}),data=await response.json();if(!response.ok)throw new Error(data.detail||'External WAN gateway could not be cleared');applyExternalGatewaySemantics(data);if(!externalWanGatewayIds.has(id))lockedNodeIds.delete(id);renderMap();$('notice').textContent=`The ${slot} External WAN gateway designation was cleared.`;$('notice').className='good';}catch(error){$('notice').textContent=error.message;$('notice').className='bad';} }
function alignSelection(axis) { const ids=movableSelection();if(ids.length<2)return;const before=capturePresentation(),centers=ids.map(id=>{const box=currentPositions.get(id);return{x:box.x+box.w/2,y:box.y+box.h/2};}),target=centers.reduce((total,item)=>total+(axis==='row'?item.y:item.x),0)/ids.length;for(const id of ids){const box=currentPositions.get(id);storeNodePosition(id,axis==='column'?target-box.w/2:box.x,axis==='row'?target-box.h/2:box.y);}renderMap();commitHistorySnapshot(before,axis==='row'?'align row':'align column'); }
function distributeSelectedNodes() { const ids=movableSelection();if(ids.length<3)return;const before=capturePresentation(),centers=ids.map(id=>{const box=currentPositions.get(id);return{id,x:box.x+box.w/2,y:box.y+box.h/2};}),spanX=Math.max(...centers.map(item=>item.x))-Math.min(...centers.map(item=>item.x)),spanY=Math.max(...centers.map(item=>item.y))-Math.min(...centers.map(item=>item.y)),axis=spanX>=spanY?'x':'y',ordered=centers.sort((a,b)=>a[axis]-b[axis]),start=ordered[0][axis],end=ordered.at(-1)[axis];ordered.forEach((item,index)=>{const box=currentPositions.get(item.id),value=start+(end-start)*index/(ordered.length-1);storeNodePosition(item.id,axis==='x'?value-box.w/2:box.x,axis==='y'?value-box.h/2:box.y);});renderMap();commitHistorySnapshot(before,'distribute selection'); }
function arrangeSelectedNodes() { const ids=movableSelection();if(ids.length<2)return;const before=capturePresentation(),bounds=boundsForIds(ids),columns=Math.ceil(Math.sqrt(ids.length)),maxWidth=Math.max(...ids.map(id=>currentPositions.get(id).w)),maxHeight=Math.max(...ids.map(id=>currentPositions.get(id).h)),cellWidth=maxWidth+45,cellHeight=maxHeight+38;ids.sort((a,b)=>String(viewNodes.get(a)?.label||a).localeCompare(String(viewNodes.get(b)?.label||b))).forEach((id,index)=>storeNodePosition(id,bounds.x+(index%columns)*cellWidth,bounds.y+Math.floor(index/columns)*cellHeight));renderMap();commitHistorySnapshot(before,'arrange selection'); }
function nudgeSelection(dx,dy,bypassSnap=false) { const ids=movableSelection();if(!ids.length)return;const before=capturePresentation(),anchor=currentPositions.get(ids[0]),annotationIds=annotationFollowersForNodeMove(ids),annotationOrigins=new Map(annotationIds.map(id=>{const item=annotations.get(id);return[id,{x:item.x,y:item.y}];}));for(const id of ids){const box=currentPositions.get(id);storeNodePosition(id,box.x+dx,box.y+dy,bypassSnap);}const next=manualPositions.get(ids[0]),actualDx=next.x-anchor.x,actualDy=next.y-anchor.y;moveFollowerAnnotations(annotationIds,annotationOrigins,actualDx,actualDy);renderMap();commitHistorySnapshot(before,'nudge selection'); }
function selectDependentBranch(id) { const ids=selectionBranchIds(id);selectedNodeIds.clear();for(const nodeId of ids)selectedNodeIds.add(nodeId);selectedId=id;updateSelectionVisuals();showDetails(viewNodes.get(id)); }
function hideContextMenu() { $('mapContextMenu').hidden=true;contextNodeId=null; }
function showContextMenu(id,x,y) { if(viewNodes.get(id)?.boundary_only)return;contextNodeId=id;if(!selectedNodeIds.has(id))selectMapNode(id,false);const node=viewNodes.get(id),isGroup=node&&(node.kind==='subnet'||node.kind==='subnet_group'),isDevice=node&&(node.kind==='device'||node.kind==='gateway'),isExternalEligible=node&&!isGroup&&node.kind!=='interface',menu=$('mapContextMenu'),wanAction=menu.querySelector('[data-context-action="wan"]'),externalAction=menu.querySelector('[data-context-action="external-wan"]'),hideAction=menu.querySelector('[data-context-action="hide"]'),lockAction=menu.querySelector('[data-context-action="lock"]'),branchAction=menu.querySelector('[data-context-action="branch"]');branchAction.hidden=!editMode||!(isGroup&&endpointModes.get(id)==='individual');menu.querySelector('[data-context-action="endpoints"]').hidden=!(isGroup&&Number(node?.host_count||0));lockAction.hidden=!editMode;wanAction.hidden=!editMode||!isDevice||externalWanGatewayId===id;wanAction.textContent=wanAnchor?.nodeId===id?'Clear WAN anchor':'Set WAN anchor';externalAction.hidden=!editMode||!isExternalEligible;externalAction.textContent=externalWanGatewayId===id?'Clear External WAN gateway':'Mark as External WAN gateway';hideAction.hidden=!editMode;hideAction.textContent=selectedNodeIds.size>1?`Hide ${selectedNodeIds.size} selected objects`:'Hide object';menu.hidden=false;menu.style.left=`${Math.min(x,window.innerWidth-230)}px`;menu.style.top=`${Math.min(y,window.innerHeight-300)}px`; }
async function runContextAction(action) { const id=contextNodeId,node=viewNodes.get(id);hideContextMenu();if(!node)return;if(action==='fit'){if(!selectedNodeIds.has(id))selectMapNode(id,false);fitSelectedNodes();return;}if(action==='lock'){toggleSelectedLocks();return;}if(action==='external-wan'){if(externalWanGatewayId===id)clearExternalWanGateway();else setExternalWanGateway(id,suggestedWanInterface(node));return;}if(action==='wan'){if(wanAnchor?.nodeId===id)clearWanAnchor();else setWanAnchor(id,suggestedWanInterface(node));return;}if(action==='hide'){hideMapObjects(selectedNodeIds.has(id)?[...selectedNodeIds]:[id]);return;}if(action==='branch'){selectDependentBranch(id);return;}if(action==='endpoints'){toggleGroupVisibility(id);return;}if(action==='copy'){const text=[node.ip,node.network,node.address,node.mac,...(node.addresses||[])].filter(Boolean).filter((value,index,items)=>items.indexOf(value)===index).join(' · ');if(!text)return;try{await navigator.clipboard.writeText(text);$('notice').textContent=`Copied ${text}`;$('notice').className='good';}catch(error){$('notice').textContent='Browser clipboard access was unavailable.';$('notice').className='bad';}} }
function miniNodeColor(node) { return externalWanGatewayIds.has(node.id)?'#ffd86b':node.kind==='gateway'?'#f4c95d':node.kind==='device'?'#5cc8ff':node.kind==='host'?'#61d095':'#c99cff'; }
function updateMinimapViewport() { const canvas=$('mapCanvas'),viewport=$('miniViewport');if(!viewport)return;
  const x=canvas.scrollLeft-(canvas.mapInsetX||0),y=canvas.scrollTop-(canvas.mapInsetY||0);
  const left=(canvas.mapInsetX||0)/zoomLevel,top=(canvas.mapInsetY||0)/zoomLevel;
  const w=mapSize.width+left+(canvas.mapInsetRight||0)/zoomLevel;
  const h=mapSize.height+top+(canvas.mapInsetBottom||0)/zoomLevel;
  $('miniMap').setAttribute('viewBox',[-left,-top,w,h].join(' '));
  viewport.setAttribute('x',x/zoomLevel);viewport.setAttribute('y',y/zoomLevel);
  viewport.setAttribute('width',Math.min(w,canvas.clientWidth/zoomLevel));
  viewport.setAttribute('height',Math.min(h,canvas.clientHeight/zoomLevel));
 }
function renderMinimap() { const mini=$('miniMap');if(!mini)return;mini.replaceChildren();mini.setAttribute('viewBox',`0 0 ${mapSize.width} ${mapSize.height}`);if(topology&&currentPositions.size){const view=buildView();for(const edge of view.edges){const a=currentPositions.get(edge.source),b=currentPositions.get(edge.target);if(!a||!b)continue;mini.append(svgEl('line',{x1:a.x+a.w/2,y1:a.y+a.h/2,x2:b.x+b.w/2,y2:b.y+b.h/2,class:'mini-edge'}));}for(const node of view.nodes){const pos=currentPositions.get(node.id);if(!pos)continue;mini.append(svgEl('rect',{x:pos.x,y:pos.y,width:Math.max(pos.w,30),height:Math.max(pos.h,20),rx:8,fill:miniNodeColor(node),stroke:miniNodeColor(node),class:`mini-node${selectedNodeIds.has(node.id)?' selected':''}${reachFocus&&reachFocusNodeIds.has(node.id)?' reach-focus-match':''}`}));}}mini.append(svgEl('rect',{id:'miniViewport',class:'mini-viewport'}));updateMinimapViewport(); }
function setMinimapVisibility(visible) { minimapVisible=Boolean(visible);$('minimap').classList.toggle('user-hidden',!minimapVisible);$('toggleMinimap').textContent=minimapVisible?'Hide minimap':'Show minimap';$('toggleMinimap').setAttribute('aria-pressed',String(minimapVisible)); }
function setMinimapSize(size) { const minimap=$('minimap');minimap.classList.remove('small','large');if(size==='small'||size==='large')minimap.classList.add(size);requestAnimationFrame(updateMinimapViewport); }
function expandedFloatingControlsSafeTop(shellRect,inset=10) { const controls=$('expandedWorkspaceControls'),scaleControls=document.querySelector('.zoom-controls'),expanded=document.body.classList.contains('map-expanded'),controlsRect=expanded&&!controls.hidden?controls.getBoundingClientRect():null,scaleRect=expanded?scaleControls?.getBoundingClientRect():null;return Math.max(inset,controlsRect?controlsRect.bottom-shellRect.top+8:inset,scaleRect?scaleRect.bottom-shellRect.top+8:inset); }
function expandedControlSafeTop(shellRect,canvasRect,inset=10) { const canvasTop=canvasRect.top-shellRect.top+inset;return Math.max(canvasTop,expandedFloatingControlsSafeTop(shellRect,inset)); }
function updateMapControlsCanvasBounds() { const shell=document.querySelector('.map-shell'),canvas=$('mapCanvas');if(!shell||!canvas)return;const shellRect=shell.getBoundingClientRect(),canvasRect=canvas.getBoundingClientRect(),inset=10,expandedSafeTop=expandedFloatingControlsSafeTop(shellRect,inset),safeTop=expandedControlSafeTop(shellRect,canvasRect,inset),canvasBottom=canvasRect.bottom-shellRect.top;shell.style.setProperty('--map-control-left',`${Math.max(inset,canvasRect.left-shellRect.left+inset)}px`);shell.style.setProperty('--map-control-right',`${Math.max(inset,shellRect.right-canvasRect.right+inset)}px`);shell.style.setProperty('--map-control-top',`${safeTop}px`);shell.style.setProperty('--expanded-safe-top',`${expandedSafeTop}px`);shell.style.setProperty('--map-control-bottom',`${Math.max(inset,shellRect.bottom-canvasRect.bottom+inset)}px`);shell.style.setProperty('--map-control-max-height',`${Math.max(180,canvasBottom-safeTop-inset)}px`); }
function setMapControlsCorner(corner,persist=false) { const panel=$('mapControlSidebar'),value=mapControlCorners.has(corner)?corner:'top-right';panel.dataset.corner=value;panel.style.left='';panel.style.top='';panel.style.right='';panel.style.bottom='';if(persist)try{localStorage.setItem(mapControlCornerStorageKey,value);}catch(error){} }
function initializeMapControlsCorner() { let corner='top-right';try{corner=localStorage.getItem(mapControlCornerStorageKey)||corner;}catch(error){}setMapControlsCorner(corner,false); }
function enableMapControlsDragging() { const panel=$('mapControlSidebar'),header=panel.querySelector('.map-control-header'),shell=document.querySelector('.map-shell'),canvas=$('mapCanvas');let active=false,offsetX=0,offsetY=0;header.onpointerdown=event=>{if(event.button!==0||event.target.closest('button'))return;event.preventDefault();updateMapControlsCanvasBounds();const rect=panel.getBoundingClientRect();offsetX=event.clientX-rect.left;offsetY=event.clientY-rect.top;active=true;panel.classList.add('dragging');panel.style.right='auto';panel.style.bottom='auto';header.setPointerCapture(event.pointerId);};header.onpointermove=event=>{if(!active)return;event.preventDefault();const shellRect=shell.getBoundingClientRect(),canvasRect=canvas.getBoundingClientRect(),panelRect=panel.getBoundingClientRect(),minLeft=canvasRect.left-shellRect.left+8,maxLeft=Math.max(minLeft,canvasRect.right-shellRect.left-panelRect.width-8),minTop=expandedControlSafeTop(shellRect,canvasRect,8),maxTop=Math.max(minTop,canvasRect.bottom-shellRect.top-panelRect.height-8),left=Math.max(minLeft,Math.min(maxLeft,event.clientX-shellRect.left-offsetX)),top=Math.max(minTop,Math.min(maxTop,event.clientY-shellRect.top-offsetY));panel.style.left=`${left}px`;panel.style.top=`${top}px`;};const finish=event=>{if(!active)return;event.preventDefault();const canvasRect=canvas.getBoundingClientRect(),panelRect=panel.getBoundingClientRect(),horizontal=panelRect.left+panelRect.width/2<canvasRect.left+canvasRect.width/2?'left':'right',vertical=panelRect.top+panelRect.height/2<canvasRect.top+canvasRect.height/2?'top':'bottom';active=false;panel.classList.remove('dragging');if(header.hasPointerCapture(event.pointerId))header.releasePointerCapture(event.pointerId);setMapControlsCorner(`${vertical}-${horizontal}`,true);};header.onpointerup=finish;header.onpointercancel=finish; }
document.addEventListener('nct:map-tutorial',event=>{
  const viewing=event.detail===$('mapScopeFilter');
  setMapControlsVisibility(viewing);
  if(viewing)event.detail.closest('details').open=true;
});
function setMapControlsVisibility(visible) { const panel=$('mapControlSidebar'),button=$('toggleMapControls');if(visible)updateMapControlsCanvasBounds();panel.hidden=!visible;button.textContent=visible?'Hide controls':'Map controls';button.setAttribute('aria-pressed',String(visible)); }
function setLegendVisibility(visible) { const panel=$('mapLegendOverlay'),button=$('toggleLegend');panel.hidden=!visible;button.textContent=visible?'Hide legend':'Show legend';button.setAttribute('aria-pressed',String(visible)); }
function renderLegend(view) {
  const legend=$('mapLegendItems'),nodes=view?.nodes||[],edges=view?.edges||[];if(!legend)return;
  const entries=[],deviceNodes=nodes.filter(node=>node.kind==='device'||node.kind==='gateway'||externalWanGatewayIds.has(node.id)),deviceTypes=new Set(deviceNodes.map(networkDeviceType));
  const deviceKeys={router:['router','↔','Router'],firewall:['firewall','▦','Firewall'],switch:['switch','⇄','Switch'],wireless:['wireless','≋','Wireless access point'],unknown:['unknown','?','Network device']};
  for(const key of ['router','firewall','switch','wireless','unknown'])if(deviceTypes.has(key)){const [css,symbol,label]=deviceKeys[key];entries.push(`<span data-legend="device-${key}"><i class="legend-device-icon ${css}">${symbol}</i>${label}</span>`);}
  if(nodes.some(node=>node.kind==='gateway'||externalWanGatewayIds.has(node.id)))entries.push('<span data-legend="gateway"><i class="dot" style="background:var(--gateway)"></i>Boundary / gateway</span>');
  if(nodes.some(node=>node.kind==='subnet'||node.kind==='subnet_group'))entries.push('<span data-legend="subnet"><i class="dot" style="background:var(--subnet)"></i>Endpoint subnet</span>');
  if(nodes.some(node=>node.kind==='host'))entries.push('<span data-legend="host"><i class="dot" style="background:var(--host)"></i>Individual host</span>');
  const marked=nodes.flatMap(n=>[n,...(n.grouped_hosts||[])]).filter(n=>n.mission_partner_identified);
  const badge=missionRoleBadge(marked.flatMap(n=>n.mission_special_roles||[]));
  if(badge)entries.push(`<span data-legend="mission-special" title="${esc(badge.detail)}" aria-label="${esc(badge.detail)}"><i class="mission-legend-marker">${esc(badge.text)}</i>Mission Partner Identified special-device role</span>`);
  const reviews=new Map();
  for(const edge of edges){
    const style=reviewStyle(edge);
    if(style&&!style.compact)reviews.set(style.label,style);
  }
  for(const {label,color,dash} of reviews.values())entries.push(`<span data-legend="review"><i class="line${dash==='none'?'':' dashed'}" style="border-color:${color}"></i>${label}</span>`);
  if(edges.some(edge=>!reviewStyle(edge)&&edge.relation==='transit_segment'&&edge.confidence==='inferred'))entries.push('<span data-legend="transit" title="Two configured interfaces share a transit subnet. A direct cable is unconfirmed."><i class="line dashed" style="border-color:var(--interface)"></i>Inferred transit link · shared subnet</span>');
  if(edges.some(edge=>edge.relation==='transit_segment'&&edge.confidence!=='inferred'))entries.push('<span data-legend="transit"><i class="line" style="border-color:var(--interface)"></i>Shared transit subnet</span>');
  if(edges.some(edge=>edge.relation==='topology_neighbor'&&!reviewStyle(edge)))entries.push('<span data-legend="identity"><i class="line" style="border-color:var(--device)"></i>LLDP/CDP neighbor report</span>');
  if(edges.some(edge=>edge.confidence==='inferred'&&edge.relation!=='transit_segment'))entries.push('<span data-legend="inferred"><i class="line dashed"></i>Inferred relationship</span>');
  const visibleHosts=nodes.flatMap(node=>node.kind==='host'?[node]:(node.grouped_hosts||[])),osFamilies=new Set(visibleHosts.map(endpointOsFamily)),osKeys={windows:['#142b45','#5cc8ff','Windows host'],linux:['#16382e','#61d095','Linux host'],macos:['#30284a','#c99cff','macOS host'],network:['#432d20','#ff9f68','Network OS'],other:['#3c341b','#f4c95d','Other OS'],unknown:['#101a29','#516678','Unknown OS']};
  for(const key of ['windows','linux','macos','network','other','unknown'])if(osFamilies.has(key)){const [background,border,label]=osKeys[key];entries.push(`<span data-legend="os-${key}"><i class="os-box" style="background:${background};border-color:${border}"></i>${label}</span>`);}
  const vendorLabels={cisco:'Cisco',juniper:'Juniper',fortinet:'Fortinet',paloalto:'Palo Alto',vmware:'VMware',vyos:'VyOS',pfsense:'pfSense',other:'Other / unknown vendor'},vendors=new Set(deviceNodes.map(networkDeviceVendor));
  for(const key of ['cisco','juniper','fortinet','paloalto','vmware','vyos','pfsense','other'])if(vendors.has(key)){const swatch=key==='other'?'<i class="vendor-swatch" style="background:#1b2932;border-color:#90a9b4"></i>':`<i class="vendor-swatch vendor-${key}"></i>`;entries.push(`<span class="vendor-key" data-legend="vendor-${key}">${swatch}${vendorLabels[key]}</span>`);}
  legend.innerHTML=entries.join('');const button=$('toggleLegend');if(button)button.disabled=!entries.length;if(!entries.length)setLegendVisibility(false);
}
function primaryWanInterfaceDetails(node) { const gateway=externalWanGateways.find(item=>(item.slot||'primary')==='primary'&&item.node_id===node.id),interfaces=wanInterfaces(node),selected=interfaces.find(item=>String(item.name||'')===String(gateway?.interface_name||''))||interfaces[0]||{},addresses=(selected.addresses||[]).length?selected.addresses:(selected.address?[selected.address]:[]);return{name:selected.name||gateway?.interface_name||'Outside interface',zone:selected.zone||'',address:addresses[0]||node.address||node.ip||''}; }
function appendExternalWanOrb(group,node,pos,deviceType,deviceVendor) { const centerX=pos.w/2,centerY=pos.h/2,outerRadius=Math.min(pos.w,pos.h)/2-5,innerRadius=79,wan=primaryWanInterfaceDetails(node),safeId=String(node.id).replace(/[^A-Za-z0-9_-]+/g,'-'),topArcId=`external-wan-top-${safeId}`,bottomArcId=`external-wan-bottom-${safeId}`,arcRadius=outerRadius-13,topArc=svgEl('path',{id:topArcId,d:`M ${centerX-arcRadius} ${centerY} A ${arcRadius} ${arcRadius} 0 0 1 ${centerX+arcRadius} ${centerY}`,class:'external-wan-text-path'}),bottomArc=svgEl('path',{id:bottomArcId,d:`M ${centerX-arcRadius} ${centerY} A ${arcRadius} ${arcRadius} 0 0 0 ${centerX+arcRadius} ${centerY}`,class:'external-wan-text-path'}),outer=svgEl('circle',{cx:centerX,cy:centerY,r:outerRadius,class:'external-wan-ring'}),inner=svgEl('circle',{cx:centerX,cy:centerY,r:innerRadius,class:'external-wan-device-core'}),wanLabel=svgEl('text',{'text-anchor':'middle',class:'external-wan-label'}),wanLabelPath=svgEl('textPath',{href:`#${topArcId}`,startOffset:'50%'}),wanDetail=svgEl('text',{'text-anchor':'middle',class:'external-wan-detail'}),wanDetailPath=svgEl('textPath',{href:`#${bottomArcId}`,startOffset:'50%'}),deviceTitle=svgEl('text',{x:centerX,y:104,'text-anchor':'middle',class:'external-device-title'}),deviceSubtitle=svgEl('text',{x:centerX,y:128,'text-anchor':'middle',class:'external-device-subtitle'}),deviceMeta=svgEl('text',{x:centerX,y:150,'text-anchor':'middle',class:'external-device-meta'}),deviceAddress=svgEl('text',{x:centerX,y:169,'text-anchor':'middle',class:'external-device-meta'}),tip=svgEl('title');wanLabelPath.textContent='EXTERNAL WAN';wanDetailPath.textContent=short([wan.name,wan.zone,wan.address].filter(Boolean).join(' · '),38);wanLabel.append(wanLabelPath);wanDetail.append(wanDetailPath);deviceTitle.textContent=short(node.label,22);deviceSubtitle.textContent=[deviceType==='unknown'?'Network device':deviceType,deviceVendor==='other'?null:deviceVendor].filter(Boolean).join(' · ');deviceMeta.textContent=`${(node.interfaces||[]).length} interfaces · ${(pos.addressLines||[]).length} addresses`;deviceAddress.textContent=short(node.ip||node.address||(node.addresses||[])[0]||'',30);tip.textContent=`External WAN through ${[wan.name,wan.zone,wan.address].filter(Boolean).join(' · ')} on ${node.label}`;outer.append(tip);group.append(outer,topArc,bottomArc,inner,wanLabel,wanDetail,deviceTitle,deviceSubtitle,deviceMeta,deviceAddress);return outer; }
function navigateFromMinimap(event) { const mini=$('miniMap'),canvas=$('mapCanvas'),point=pointerPosition(mini,event);canvas.scrollLeft=(canvas.mapInsetX||0)+point.x*zoomLevel-canvas.clientWidth/2;canvas.scrollTop=(canvas.mapInsetY||0)+point.y*zoomLevel-canvas.clientHeight/2;updateMinimapViewport(); }
function setLassoMode(enabled) { lassoMode=Boolean(enabled);$('mapCanvas').classList.toggle('lasso',lassoMode);$('toggleLasso').setAttribute('aria-pressed',String(lassoMode));$('toggleLasso').textContent=lassoMode?'Box select on':'Box select'; }
  function enableCanvasNavigation() { const canvas=$('mapCanvas'),mini=$('miniMap');canvas.addEventListener('wheel',event=>{event.preventDefault();const rect=canvas.getBoundingClientRect(),anchor={x:event.clientX-rect.left,y:event.clientY-rect.top};setZoom(zoomLevel*(event.deltaY<0?1.12:.89),anchor);},{passive:false});canvas.addEventListener('scroll',updateMinimapViewport,{passive:true});canvas.addEventListener('pointerdown',event=>{if(event.button!==0||event.target.closest?.('.node,.edge-hit,.edge-route-handle,.edge-label'))return;hideContextMenu();if(lassoMode){event.preventDefault();const start=pointerClientPosition($('map'),event.clientX,event.clientY),rect=svgEl('rect',{x:start.x,y:start.y,width:0,height:0,class:'lasso-box'});$('map').append(rect);lassoState={start,current:start,rect,additive:event.shiftKey};canvas.setPointerCapture(event.pointerId);return;}panState={id:event.pointerId,moved:false,x:event.clientX,y:event.clientY,left:canvas.scrollLeft,top:canvas.scrollTop};canvas.classList.add('panning');canvas.setPointerCapture(event.pointerId);});canvas.addEventListener('pointermove',event=>{if(lassoState){const point=pointerClientPosition($('map'),event.clientX,event.clientY),left=Math.min(lassoState.start.x,point.x),top=Math.min(lassoState.start.y,point.y);lassoState.current=point;lassoState.rect.setAttribute('x',left);lassoState.rect.setAttribute('y',top);lassoState.rect.setAttribute('width',Math.abs(point.x-lassoState.start.x));lassoState.rect.setAttribute('height',Math.abs(point.y-lassoState.start.y));return;}if(!panState||event.pointerId!==panState.id)return;
    if(!panState.moved&&Math.hypot(event.clientX-panState.x,event.clientY-panState.y)<=3)return;
    panState.moved=true;
    autoFitMap=false;canvas.scrollLeft=panState.left-(event.clientX-panState.x);canvas.scrollTop=panState.top-(event.clientY-panState.y);});const finish=event=>{if(lassoState){const left=Math.min(lassoState.start.x,lassoState.current.x),right=Math.max(lassoState.start.x,lassoState.current.x),top=Math.min(lassoState.start.y,lassoState.current.y),bottom=Math.max(lassoState.start.y,lassoState.current.y),additive=lassoState.additive;lassoState.rect.remove();lassoState=null;clearEdgeSelection(false);if(!additive)selectedNodeIds.clear();for(const [id,box] of currentPositions)if(box.x<=right&&box.x+box.w>=left&&box.y<=bottom&&box.y+box.h>=top)selectedNodeIds.add(id);selectedId=[...selectedNodeIds].at(-1)||null;updateSelectionVisuals();if(selectedId)showDetails(viewNodes.get(selectedId));else emptyDetails();if(canvas.hasPointerCapture(event.pointerId))canvas.releasePointerCapture(event.pointerId);return;}if(!panState||event.pointerId!==panState.id)return;
    const backgroundClick=!panState.moved&&event.type==='pointerup';
    panState=null;canvas.classList.remove('panning');
    if(backgroundClick)clearMapSelection();if(canvas.hasPointerCapture(event.pointerId))canvas.releasePointerCapture(event.pointerId);};canvas.addEventListener('pointerup',finish);canvas.addEventListener('pointercancel',finish);canvas.addEventListener('lostpointercapture',event=>{if(event.target===canvas)finish(event)});mini.addEventListener('pointerdown',event=>{if(event.button!==0)return;event.preventDefault();minimapDragging=true;mini.setPointerCapture(event.pointerId);navigateFromMinimap(event);});mini.addEventListener('pointermove',event=>{if(minimapDragging)navigateFromMinimap(event);});const finishMini=event=>{minimapDragging=false;if(mini.hasPointerCapture(event.pointerId))mini.releasePointerCapture(event.pointerId);};mini.addEventListener('pointerup',finishMini);mini.addEventListener('pointercancel',finishMini); }
let inspectedEdgeId=null,previewInterfaceId=null,visibleConnections=new Map();
const topologyEvidenceIndexes=new WeakMap();

function mapEvidenceIndex() {
  let index=topologyEvidenceIndexes.get(topology);
  if(index)return index;
  index={ports:new Map(),devicePorts:new Map(),traces:new Map()};
  for(const node of topology.nodes) {
    if(node.kind==='interface'){
      index.ports.set(node.id,node);
      if(!index.devicePorts.has(node.device_id))index.devicePorts.set(node.device_id,new Map());
      const devicePorts=index.devicePorts.get(node.device_id);
      devicePorts.set(node.interface,devicePorts.has(node.interface)?null:node);
    }
    for(const path of node.paths||[])if(path.id)index.traces.set(path.id,path);
  }
  topologyEvidenceIndexes.set(topology,index);
  return index;
}

function connectionEvidenceLink(source, label='Saved evidence') {
  if(!/^\/(?:api\/(?:device-configs|scan-runs|imports)\/|download\/)[^\\\s]+$/.test(source?.url||''))return '';
  return ` <a href="${esc(source.url)}" target="_blank" rel="noopener">${esc(label)}</a>`;
}

function mapTrafficLink(url) {
  if(!url?.startsWith('/network-map/traffic?selection='))return '';
  return `<a class="button-link secondary" href="${esc(url)}" target="_blank" rel="noopener">Open traffic details (new tab)</a>`;
}

function connectionValue(label, value, source) {
  const values=Array.isArray(value)?value:[value].filter(Boolean);
  return `<dt>${esc(label)}</dt><dd>${values.length?esc(values.join(' / ')):'Unknown'}${values.length?connectionEvidenceLink(source):''}</dd>`;
}

function interfaceFields(port, name, nameSource) {
  const source=port?.detail_source,details=port?.link_details||{};
  return `<dl class="connection-fields">
    ${connectionValue('Interface',name||port?.interface,nameSource||source)}
    ${connectionValue('IP / CIDR',source&&(port.addresses?.length?port.addresses:port?.address),source)}
    ${connectionValue('VLAN',details.vlan,source)}
    ${connectionValue('Description',details.description,source)}
    ${connectionValue('Link state',details.state,source)}
    ${connectionValue('Port speed',details.speed,source)}
  </dl>`;
}

function connectionPort(edge, side, interfaceNodes) {

  const port=interfaceNodes.get(edge[`${side}_interface_id`]);
  if(!port?.detail_source||port.device_id!==edge[side])return null;
  if(edge.relation==='transit_segment')return port;
  const observations=edge.connection_observations||[];
  return observations.length&&observations.every(item=>item.source?.url===port.detail_source.url)?port:null;
}

function connectionSpeed(port) {
  const values=port?.link_details?.speed;
  return values?.length===1?values[0]:null;
}

function reportedConnectionInterface(reports,side) {
  const field=`${side}_interface`;
  const names=[...new Set(reports.map(item=>item[field]).filter(Boolean))];
  if(names.length!==1||!reports.every(item=>item[field]===names[0]))return {};
  return {name:names[0],source:reports.find(item=>item.source?.url)?.source};
}

function updateConnectionHighlights() {
  for(const [id,{edge,path,hit}] of visibleConnections) {
    path.classList.toggle('inspected',id===inspectedEdgeId);
    path.classList.toggle('interface-preview',Boolean(previewInterfaceId&&
      (edge.source_interface_id===previewInterfaceId||edge.target_interface_id===previewInterfaceId)));
    hit.setAttribute('aria-pressed',String(id===inspectedEdgeId));
  }
  focusMapLines();
}

function clearConnectionInspector() {
  inspectedEdgeId=null;
  previewInterfaceId=null;
  updateConnectionHighlights();
}

function showConnectionDetails(connection) {
  const {edge,source,target,left,right}=connection;
  const observations=edge.connection_observations||[];
  const {traces}=mapEvidenceIndex();
  const paths=[...new Set(observations.map(item=>item.trace_id).filter(Boolean))].map(id=>traces.get(id)).filter(Boolean);
  const relation={
    transit_segment:'Shared transit subnet · direct adjacency inferred',
    directly_connected:'Configured interface or route',
    next_hop:'Reported next hop',
    arp_neighbor:'Observed in a neighbor table',
    topology_neighbor:'Reported by LLDP or CDP',
    switchport_learning:'Learned MAC address',
    trace_hop:'Observed traceroute hop',
    trace_destination:'Destination associated with the saved traceroute',
    observed_translation:'Observed translation matched to two saved Arkime sessions',
    reviewed_scope_attachment:'Reviewed interface attachment',
  }[edge.relation]||'Map association';
  const reports=observations.filter(item=>!item.trace_id);
  const pair=edgePairKey(edge);
  const alternatives=[...visibleConnections].filter(([id,item])=>id!==inspectedEdgeId&&edgePairKey(item.edge)===pair);
  function end(label,node,port,side) {
    const {name,source}=reportedConnectionInterface(reports,side);
    return `<section><h3>${label} · ${esc(node?.label||'Unknown device')}</h3>${interfaceFields(port,name,source)}</section>`;
  }
  function tracePath(path) {
    const hops=(path.hops||[]).filter(item=>!item.tool_local);
    const rows=[];
    let previous=null;
    for(const hop of hops) {
      const ttl=Number(hop.ttl);
      if(previous!==null&&ttl>previous+1)rows.push('<li>One or more unobserved hops</li>');
      rows.push(`<li>${ttl>0?`Hop ${ttl} · `:''}${esc(hop.ip)} · ingress Unknown · egress Unknown</li>`);
      previous=ttl>0?ttl:null;
    }
    return `<div class="connection-trace"><ol>${rows.join('')}</ol>${connectionEvidenceLink(path.source,'Saved traceroute')}${path.source?.timestamp?` <span class="meta">${esc(path.source.timestamp)}</span>`:''}</div>`;
  }
  $('details').innerHTML=`<h2>Connection details</h2>
    <p><strong>${esc(source?.label||'Unknown device')} ↔ ${esc(target?.label||'Unknown device')}</strong></p>
    <p class="meta">${esc(relation)}</p>
    <p class="meta">Line appearance · <span id="inspectedLineStyle">${esc(connectionStyleReason(edge))}</span></p>
    ${vlanFocus.details(connection)}
    ${edge.linkEvidence?linkEvidenceSummary(edge,viewNodes):mapTrafficLink(edge.traffic_url)}
    <div class="connection-ends">${end('End A',source,left,'source')}${end('End B',target,right,'target')}</div>
    <details class="connection-path"><summary>End-to-end path</summary>
      ${paths.length?paths.map(tracePath).join(''):'<p>Only this connection is shown. The path beyond it is unknown.</p>'}
      ${edge.relation==='trace_destination'?'<p>The trace did not record a hop to this destination.</p>':''}
    </details>
    ${!edge.linkEvidence&&reports.length?`<details class="connection-path"><summary>Saved reports (${reports.length})</summary><ul class="list">
      ${reports.map(item=>`<li>${item.protocol?`<strong>${esc(item.protocol)}</strong> · `:''}
        ${esc(item.source_interface||'Unknown')} ↔ ${esc(item.target_interface||'Unknown')}
        ${connectionEvidenceLink(item.source)}${item.source?.timestamp?` <span class="meta">${esc(item.source.timestamp)}</span>`:''}
        ${item.evidence?`<div class="meta">${esc(item.evidence)}</div>`:''}</li>`).join('')}
    </ul></details>`:''}
    ${alternatives.length?`<details class="connection-path"><summary>Other connections between these devices</summary>
      <ul class="list">${alternatives.map(([id,item])=>`<li><button type="button" class="secondary" data-other-connection="${esc(id)}">${esc(item.edge.label||item.edge.relation)}</button></li>`).join('')}</ul>
    </details>`:''}`;
  if(edge.attachment){
    const hint=document.createElement('p');hint.textContent=attachmentLabel(edge.attachment);
    $('details').append(hint);
  }
  mountLinkReview($('details'),edge);
  for(const button of $('details').querySelectorAll('[data-other-connection]')) {
    button.onclick=()=>{selectEdge(button.dataset.otherConnection);$('details').focus({preventScroll:true});};
  }
  syncDetailsVisibility(true);
}

function bindInterfaceDetails(device, interfaces) {
  const rows=[...$('details').querySelectorAll('[data-map-interface]')];
  const devicePorts=mapEvidenceIndex().devicePorts.get(device.id);
  for(const row of rows) {
    const iface=interfaces[Number(row.dataset.mapInterface)],port=devicePorts?.get(iface.name);
    if(port){
      const hint=document.createElement('span');
      hint.className='meta';hint.style.display='block';hint.textContent=scopeSummary(port);row.append(hint);
    }
    function preview() {
      previewInterfaceId=row.matches(':hover,:focus-visible')?port?.id:null;
      updateConnectionHighlights();
    }
    for(const event of ['pointerenter','pointerleave','focus','blur'])row.addEventListener(event,preview);
    row.onclick=()=>{
      previewInterfaceId=null;
      updateConnectionHighlights();
      $('details').innerHTML=`<button type="button" class="secondary" id="backToDeviceDetails">Back to device</button>
        <h2>${esc(iface.name||'Interface')}</h2><p class="meta">${esc(device.label)}</p>
        ${interfaceFields(port,port?null:iface.name)}`;
      interfaceScopeReview(port);
      const back=$('backToDeviceDetails');
      back.onclick=()=>{showDetails(device);$('details').querySelector(`[data-map-interface="${row.dataset.mapInterface}"]`)?.focus();};
      back.focus({preventScroll:true});
    };
  }
}

function renderMap() {
  const lines=$('edgeStyle');
  lines.value=edgeStyle;
  lines.title=layoutMode==='hierarchy'?'Choose any line style while keeping the top-down hierarchy.':'Default connection line style';
  if(typeof syncMapCaptureLayer==='function')syncMapCaptureLayer();
  const svg=$('map'),focusedEdge=document.activeElement?.matches('.edge-hit')?document.activeElement.dataset.edgeId:null;
  visibleConnections.clear();lineGroups=[];sharedEnds.clear();
  if($('mapLineGroup').open)$('mapLineGroup').close();
  ensureLockedNodePositions();svg.replaceChildren();currentNodeElements=new Map();wanUplinkElement=null;wanUplinkTerminal=null;updateWanBoundaryMarker(); if(!topology||!topology.nodes.length) { parkingView={nodes:[],edges:[]};renderParkingLot(parkingView);renderLegend(parkingView);const cards=visibleManualCards();
  mapSize={width:Math.max(1120,...cards.map(card=>card.x+card.w+24)),height:Math.max(720,...cards.map(card=>card.y+card.h+32))};
  currentPositions=new Map();gatewayCompanions.clear();gatewayFrames.clear();
  svg.setAttribute('viewBox','0 0 '+mapSize.width+' '+mapSize.height);applyZoom();const text=svgEl('text',{x:560,y:340,'text-anchor':'middle',fill:'#9eb0b8'}); text.textContent='No saved topology evidence is available yet.'; if(!cards.length)svg.append(text);manualCards.render(svg);renderHiddenObjectsList();renderMinimap(); return; }
  const fullView=buildView();
  parkingView=fullView;
  renderParkingLot(fullView);
  const view=stagedMapView(fullView);
  const lens=vlanFocus.analyst(view);
  renderHiddenObjectsList();updateWanBoundaryMarker();

  // Board coordinates depend on content only. Growing the viewport must
  // never move unplaced objects on a partially saved board.
  const sizes=view.nodes.map(nodeDimensions);
  const area=sizes.reduce((total,size)=>total+(size.w+130)*(size.h+100),0);
  let width=Math.max(1120,Math.ceil(Math.sqrt(Math.max(area,1)*1.45)),...sizes.map(size=>size.w+500));
  let height=Math.max(720,Math.ceil(area/width)+320,...sizes.map(size=>size.h+280));
  for(const [index,node] of view.nodes.entries()){
    const manual=manualPositions.get(node.id);
    if(!manual)continue;
    width=Math.max(width,Math.ceil(manual.x+sizes[index].w+30));
    height=Math.max(height,Math.ceil(manual.y+sizes[index].h+30));
  }
  for(const item of annotations.values()){
    width=Math.max(width,Math.ceil(item.x+item.w+30));
    height=Math.max(height,Math.ceil(item.y+item.h+30));
  }
  const positions=layoutForView(view,width,height),gatewayGroups=applyGatewayCompoundLayout(fullView,positions);
  const cards=visibleManualCards();
  ({width,height}=arrangeMapBoxes(view,positions,gatewayGroups,width,height,cards));
  ({width,height}=expandSubnetBoxes(positions,cards,width,height));

  // Extra workspace is scrollable space beyond the arranged content.
  if(document.body.classList.contains('map-expanded')){
    const canvas=$('mapCanvas'),dimensionScale=Math.sqrt(workspaceAreaScale);
    const availableWidth=Math.max(canvas.clientWidth-22,1)*dimensionScale;
    const availableHeight=Math.max(canvas.clientHeight-22,1)*dimensionScale;
    const canvasRatio=availableWidth/availableHeight;
    width=Math.max(width,availableWidth);
    height=Math.max(height,availableHeight);
    if(width/height<canvasRatio)width=Math.ceil(height*canvasRatio);
    else height=Math.ceil(width/canvasRatio);
    expandedMapExtent={width,height};
  }else if(expandedMapExtent){
    width=Math.max(width,expandedMapExtent.width);
    height=Math.max(height,expandedMapExtent.height);
  }
  // Center newly generated content in the usable board, including the
  // space added by expanded mode. Never recenter a partially saved layout.
  if(positions.size&&!cards.length&&!annotations.size&&
     ![...positions.keys()].some(id=>manualPositions.has(id)||lockedNodeIds.has(id))){
    const boxes=[...positions.values()];
    const dx=Math.round((width-Math.min(...boxes.map(b=>b.x))-Math.max(...boxes.map(b=>b.x+b.w)))/2);
    const dy=Math.round((height-Math.min(...boxes.map(b=>b.y))-Math.max(...boxes.map(b=>b.y+b.h)))/2);
    for(const b of boxes){
      b.x+=dx;b.y+=dy;
      if(b.expansionAnchor)b.expansionAnchor={x:b.expansionAnchor.x+dx,y:b.expansionAnchor.y+dy};
    }
  }
  mapSize={width,height};
  svg.setAttribute('viewBox',`0 0 ${width} ${height}`);applyZoom();if(gridSize){const defs=svgEl('defs'),pattern=svgEl('pattern',{id:'mapGrid',width:gridSize,height:gridSize,patternUnits:'userSpaceOnUse'}),gridPath=svgEl('path',{d:`M ${gridSize} 0 L 0 0 0 ${gridSize}`,class:'map-grid-line'}),fill=svgEl('rect',{x:0,y:0,width,height,class:'map-grid-fill'});pattern.append(gridPath);defs.append(pattern);svg.append(defs,fill);}
  ensureLockedNodePositions(positions);currentPositions=positions;renderGatewayCompounds(svg,gatewayGroups);renderAnnotations(svg);
    const endpointCaptions=lineDisplay.labels==='selected'||lens.active||reachFocus?null:new Set(),edgeVisuals=[],{ports:interfaceNodes}=mapEvidenceIndex();
  const wanSourceId=wanUplinkSourceId();if(wanAnchor&&externalWanGatewayId!==wanAnchor.nodeId&&wanSourceId&&positions.has(wanSourceId)){wanUplinkElement=svgEl('path',{class:'wan-uplink','data-edge-source':wanSourceId,'data-edge-target':'wan:external','data-edge-relation':'wan_uplink'});const wanTip=svgEl('title');wanTip.textContent=`WAN through ${wanAnchor.label}`;wanUplinkElement.append(wanTip);wanUplinkTerminal=svgEl('circle',{r:5,class:'wan-uplink-terminal','data-edge-source':wanSourceId,'data-edge-target':'wan:external','data-edge-relation':'wan_uplink'});svg.append(wanUplinkElement,wanUplinkTerminal);updateWanUplinkGeometry();}
    const drawingEdges=lens.active||reachFocus||overlayMode==='speed'||overlayMode==='scopes'?view.edges:consolidateMapLinks(view.edges,view.nodes,true);
    renderLegend({nodes:view.nodes,edges:drawingEdges});
    const obstacles=[...positions].map(([id,b])=>[b.x,b.y,b.x+b.w,b.y+b.h,id]);
    for(const [id,c] of manualDevices){
      if(!$('mapScopeFilter').value||c.scope===$('mapScopeFilter').value)
        obstacles.push([c.x,c.y,c.x+236,c.y+88,id]);
    }
    const detour=routeAroundBoxes(obstacles,width,height);
    const plans=planLineSpacing(drawingEdges,positions);
    configureLineDrawing(svg,drawingEdges,positions,plans);
    for(const edge of drawingEdges) {
      if(!positions.has(edge.source)||!positions.has(edge.target))continue;
      const edgeId=edgeRouteKey(edge),connectionStyle=effectiveConnectionStyle(edge);
      const isTransit=edge.relation==='transit_segment',isTopology=edge.relation==='topology_neighbor',path=svgEl('path',{class:`edge${edge.confidence==='inferred'?' inferred':''}${isTransit?' transit':''}${isTopology?' topology':''}${selectedEdgeId===edgeId?' selected':''}`,'data-edge-source':edge.source,'data-edge-target':edge.target,'data-edge-id':edgeId,'data-edge-relation':edge.relation||''}),hit=svgEl('path',{class:'edge-hit',tabindex:0,role:'button','aria-label':`Connection between ${viewNodes.get(edge.source)?.label||edge.source} and ${viewNodes.get(edge.target)?.label||edge.target} · ${edge.label||edge.relation}`,'data-edge-source':edge.source,'data-edge-target':edge.target,'data-edge-id':edgeId,'data-edge-relation':edge.relation||'','data-edge-label':edge.label||edge.relation,'data-edge-style':connectionStyle});
      const review=reviewStyle(edge);
      if(review&&!lens.active&&!reachFocus){
        path.style.stroke=review.color;path.style.strokeDasharray=review.dash;
        path.dataset.review=reviewTransit(edge).link_review.state;
        hit.setAttribute('aria-label',hit.getAttribute('aria-label')+' · '+review.detail);
      }
      const tooltip=svgEl('title');tooltip.textContent=(review?review.detail+' · ':'')+`${edge.label} · ${edge.confidence}${edge.evidence?' · '+edge.evidence:''}`;path.append(tooltip);hit.onpointerdown=event=>event.stopPropagation();hit.onclick=event=>{event.stopPropagation();selectEdge(edgeId);};
      hit.onkeydown=event=>{if(event.key==='Enter'||event.key===' '){event.preventDefault();event.stopPropagation();selectEdge(edgeId);}};
      svg.append(path,hit);
      const source=viewNodes.get(edge.source),target=viewNodes.get(edge.target);
      const left=connectionPort(edge,'source',interfaceNodes),right=connectionPort(edge,'target',interfaceNodes);
      const attachmentStyle=!lens.active&&scopeEdgeStyle(edge,left,right);
      if(attachmentStyle){
        path.dataset.scopeState=attachmentStyle.label;
        path.style.stroke=attachmentStyle.color;path.style.strokeDasharray=attachmentStyle.dash;
        hit.setAttribute('aria-label',hit.getAttribute('aria-label')+' · '+attachmentStyle.label);
        tooltip.textContent=attachmentStyle.label+' · '+tooltip.textContent;
      }
      const endpointAttributes={'data-edge-source':edge.source,'data-edge-target':edge.target,'data-edge-id':edgeId,'data-edge-relation':edge.relation||''},showEndpointLabels=!edge.suppress_endpoint_labels,speedOverlay=overlayMode==='speed',sourceLabel=speedOverlay?connectionSpeed(left):showEndpointLabels&&endpointCaption(edge,'source',endpointCaptions),targetLabel=speedOverlay?connectionSpeed(right):showEndpointLabels&&endpointCaption(edge,'target',endpointCaptions),sourceEndpointLabel=sourceLabel?svgEl('text',{class:'edge-endpoint-label',...endpointAttributes}):null,targetEndpointLabel=targetLabel?svgEl('text',{class:'edge-endpoint-label',...endpointAttributes}):null;
      if(sourceEndpointLabel){if(speedOverlay)sourceEndpointLabel.dataset.portSpeed='true';sourceEndpointLabel.textContent=short(sourceLabel,32);svg.append(sourceEndpointLabel)}
      if(targetEndpointLabel){if(speedOverlay)targetEndpointLabel.dataset.portSpeed='true';targetEndpointLabel.textContent=short(targetLabel,32);svg.append(targetEndpointLabel)}
      let label=null,labelLines=[];
      const vlanStyle=lens.styles.get(edge);
      if(vlanStyle||(!speedOverlay&&(edge.interface_label||isTransit||isTopology)&&!edge.hide_label)){labelLines=vlanStyle?[vlanStyle.title]:connectionLabelLines(edge)}
      if(attachmentStyle)labelLines=[short(attachmentStyle.label,36)];
      if(review&&!review.compact&&!lens.active&&!speedOverlay&&!reachFocus)labelLines=[review.detail,...labelLines];
      if(labelLines.length){label=svgEl('text',{'text-anchor':'middle',class:'edge-label',...endpointAttributes});labelLines.forEach((value,index)=>{const line=svgEl('tspan',{dy:index?13:0,class:index>1?'edge-label-line edge-label-detail':'edge-label-line'});line.textContent=short(value,index>1?38:32);label.append(line);});const labelTip=svgEl('title');labelTip.textContent=edge.evidence?`${edge.label} · ${edge.evidence}`:edge.label;label.append(labelTip);label.onpointerdown=event=>event.stopPropagation();label.onclick=event=>{event.stopPropagation();selectEdge(edgeId);};svg.append(label)}
      visibleConnections.set(edgeId,{edge,path,hit,source,target,left,right,
        labels:[label,sourceEndpointLabel,targetEndpointLabel].filter(Boolean)});
      const handle=editMode&&selectedEdgeId===edgeId&&connectionStyle==='orthogonal'?svgEl('circle',{r:8,class:'edge-route-handle',...endpointAttributes}):null;if(handle)svg.append(handle);
      const item={edge,edgeId,path,hit,label,labelLines,sourceEndpointLabel,targetEndpointLabel,handle,plan:sharedEnds.has(edgeId)?null:plans.get(edgeId)};edgeVisuals.push(item);updateEdgeGeometry(item,positions);hit.dataset.edgeDirection=handle?.dataset.direction||'';if(handle)enableEdgeRouteHandle(handle,item,positions,svg,edgeVisuals);
    }
    for(const item of edgeVisuals){
      const route=edgeRoutes.get(item.edgeId);
      if(route?.direction||route?.ratio!=null)continue;
      const path=detour(item.path.getAttribute('d'),item.edge.source,item.edge.target);
      if(!path)continue;
      item.path.setAttribute('d',path.path);item.hit.setAttribute('d',path.path);
      const [x,y]=path.mid;
      if(item.label){
        item.label.setAttribute('x',x);item.label.setAttribute('y',y-(item.labelLines.length>1?12:7));
        for(const line of item.label.querySelectorAll('tspan'))line.setAttribute('x',x);
      }
      if(item.handle){item.handle.setAttribute('cx',x);item.handle.setAttribute('cy',y)}
    }
    resolveEndpointLabelCollisions(edgeVisuals,positions);
    if(selectedEdgeId&&!visibleConnections.has(selectedEdgeId))selectedEdgeId=null;
    if(inspectedEdgeId&&(!visibleConnections.has(inspectedEdgeId)||Boolean(visibleConnections.get(inspectedEdgeId).edge.linkEvidence)!==Boolean($('details').querySelector('.link-evidence')))){
      clearConnectionInspector();
      emptyDetails();
    }else if(inspectedEdgeId&&$('inspectedLineStyle')){
      $('inspectedLineStyle').textContent=connectionStyleReason(visibleConnections.get(inspectedEdgeId).edge);
    }
  for(const node of view.nodes) {
    const pos=positions.get(node.id);if(!pos)continue;const emptySubnet=node.kind==='subnet'&&Number(node.observed_count||0)===0,isExternalWan=externalWanGatewayIds.has(node.id),isPrimaryWan=node.id===externalWanGatewayId,isPortalWan=isPrimaryWan&&wanGatewayPresentation==='portal',isNetworkDevice=node.kind==='device'||node.kind==='gateway'||isExternalWan,deviceType=isNetworkDevice?networkDeviceType(node):'',deviceVendor=isNetworkDevice?networkDeviceVendor(node):'',deviceEvidence=isNetworkDevice?networkDeviceEvidence(node):'',isGroup=node.kind==='subnet'||node.kind==='subnet_group',isGrouped=isGroup&&node.endpoint_mode==='grouped',isWanAnchor=wanAnchor?.nodeId===node.id||secondaryWanAnchor?.nodeId===node.id,classes=`node ${node.kind}${isNetworkDevice?` device-type-${deviceType} vendor-${deviceVendor} device-identity-${deviceEvidence}`:''}${selectedNodeIds.has(node.id)?' selected':''}${lockedNodeIds.has(node.id)?' locked':''}${isWanAnchor&&!isPrimaryWan?' wan-anchor':''}${isPortalWan?' external-wan-orb':isExternalWan?' secondary-wan':''}${emptySubnet?' needs-scan':''}${isGrouped?' grouped':''}${node.mission_partner_identified?' mission-special':''}${overlayClass(node)}`;
    const addressSummary=(pos.addressLines||[]).join(', '),textX=isNetworkDevice?48:12,identityLabel=isNetworkDevice?`${deviceType==='unknown'?'network device':deviceType}, ${networkDeviceEvidenceLabel(node)}`:node.kind,group=svgEl('g',{class:classes,'data-node':node.id,tabindex:'0',role:'button','aria-label':`${identityLabel} ${node.label}${addressSummary?' '+addressSummary:''}`,'transform':`translate(${pos.x} ${pos.y})`}),rect=svgEl('rect',{x:0,y:0,width:pos.w,height:pos.h}),title=svgEl('text',{x:textX,y:22,class:'node-title'}),subtitle=svgEl('text',{x:textX,y:42,class:'node-subtitle'}),badge=node.mission_partner_identified&&missionRoleBadge(node.mission_special_roles),badgeRight=pos.w-(lockedNodeIds.has(node.id)?32:10);
    const titleWidth=badgeRight-textX-(badge?.width||0);
    title.textContent=short(node.label,badge?Math.max(4,Math.floor(titleWidth/8)):Math.max(20,Math.floor((pos.w-textX-12)/7)));
    if(isGroup){const endpoints=Number(node.host_count||0),devices=Number(node.infrastructure_count||0),mode=node.endpoint_mode||'collapsed',sortLabels={hostname:'hostname',os:'OS'};if(Number(node.observed_count||0)===0)subtitle.textContent='0 observations · characterization needed';else if(mode==='grouped')subtitle.textContent=`${Number(node.grouped_match_count??endpoints)} of ${endpoints} endpoints · ${node.endpoint_sort==='ip'?'sorted by IP':`grouped by ${sortLabels[node.endpoint_sort]||'OS'}`}`;else if(mode==='individual')subtitle.textContent=`${endpoints} endpoint${endpoints===1?'':'s'} · individual lines`;else subtitle.textContent=`${endpoints} endpoint${endpoints===1?'':'s'}${devices?` · ${devices} device${devices===1?'':'s'}`:''} · collapsed`;}
    else if(isNetworkDevice)subtitle.textContent=isExternalWan?`${isPrimaryWan?'Primary':'Secondary'} External WAN gateway`:[node.role_label||(deviceType==='unknown'?'Network device':deviceType),node.vendor].filter(Boolean).join(' · ');else subtitle.textContent=short(node.address||node.ip||node.network||node.role||node.kind);if(isPortalWan)appendExternalWanOrb(group,node,pos,deviceType,deviceVendor);else{group.append(rect);if(isNetworkDevice)appendDeviceSymbol(group,node);group.append(title,subtitle);}if(lockedNodeIds.has(node.id)){const lock=svgEl('text',{x:pos.w-(isPortalWan?32:18),y:isPortalWan?48:21,class:'node-lock','text-anchor':'middle'});lock.textContent='◆';const lockTip=svgEl('title');lockTip.textContent='Layout position locked';lock.append(lockTip);group.append(lock);}if(!isPortalWan){const zoomDetail=svgEl('text',{x:12,y:pos.h+16,class:'node-zoom-detail'});zoomDetail.textContent=short(nodeZoomDetail(node),Math.max(28,Math.floor(pos.w/6.2)));group.append(zoomDetail);}const parkingStatus=parkingLinkCounts.get(node.id);if(editMode&&parkingStatus?.waiting){const pending=svgEl('text',{x:pos.w-12,y:pos.h+16,class:'node-parking-status','text-anchor':'end'});pending.textContent=`${parkingStatus.waiting} connection${parkingStatus.waiting===1?'':'s'} waiting`;group.append(pending);}if(isGroup)appendEndpointNodeControls(group,node,pos);
    if(isGrouped&&pos.groupedLayout)drawGroupedHosts(group,node,pos,subtitle,lens);
    if(isGroup&&node.ownership){
      const label=ownershipLabel(node.ownership)+(node.ownership.exceptions?' (exceptions)':'');
      const detail=ownershipDetail(node.ownership)+' · '+subtitle.textContent;
      const tip=svgEl('title');tip.textContent=detail;group.prepend(tip);
      group.setAttribute('aria-label',group.getAttribute('aria-label')+' · '+detail);
      if(node.ownership.exceptions||node.ownership.classification==='external')
        subtitle.textContent=short(label+' · '+subtitle.textContent,Math.floor((pos.w-24)/6.4));
    }
    if(badge){
      appendMissionBadge(group,badge,isPortalWan?pos.w/2:badgeRight,isPortalWan?78:21,false,isPortalWan);
      if(!isPortalWan)title.dataset.roleSpace=titleWidth;
    }
    if(isNetworkDevice&&!isPortalWan){const interfaceCount=(node.interfaces||[]).length,addressCount=(pos.addressLines||[]).length,line=svgEl('text',{x:48,y:60,class:'node-address'});line.textContent=addressCount?`${interfaceCount} interface${interfaceCount===1?'':'s'} · ${addressCount} address${addressCount===1?'':'es'}`:'No interface IPs parsed';group.append(line);}currentNodeElements.set(node.id,group);if(isGrouped)enableGroupedResize(group,node,pos,positions,edgeVisuals,svg,rect);enableNodeDrag(group,node,pos,positions,edgeVisuals,svg,width,height);group.onclick=event=>{event.stopPropagation();if(group.dataset.dragged==='true'){group.dataset.dragged='false';return;}selectMapNode(node.id,event.shiftKey,true);};globalThis.NCTQuick?.bind(group,node.ip,mapNodeScope(node),mapDisplayScopes.get(node.scope_id),(x,y)=>showContextMenu(node.id,x,y));group.oncontextmenu=event=>{event.preventDefault();event.stopPropagation();showContextMenu(node.id,event.clientX,event.clientY);};group.onkeydown=event=>{if(event.key==='Enter'||event.key===' '){event.preventDefault();selectMapNode(node.id,event.shiftKey,true)}};svg.append(group);
  }
    // Bound wide glyphs in device names without changing the board coordinates.
    const wideTitles=[...svg.querySelectorAll('text[data-role-space]')].filter(t=>t.getComputedTextLength()>Number(t.dataset.roleSpace));
    for(const t of wideTitles){
      t.setAttribute('textLength',t.dataset.roleSpace);
      t.setAttribute('lengthAdjust','spacingAndGlyphs');
    }
    for(const item of edgeVisuals)for(const endpointLabel of [item.label,item.sourceEndpointLabel,item.targetEndpointLabel])if(endpointLabel)svg.append(endpointLabel);
    if(typeof applyCaptureMarkers==='function')applyCaptureMarkers(view.nodes,positions);
    drawLineGroups(svg);
    manualCards.render(svg,detour);
    vlanFocus.decorate(svg,lens);
    drawMapJumps(svg);
    if(editMode)for(const [id,box] of currentPositions)if(!manualPositions.has(id))manualPositions.set(id,boardAnchor(box));
    applyFilter();applyReachFocus();updateSelectionVisuals();updateEdgeTools();updateConnectionHighlights();updateWanUplinkGeometry();renderMinimap();
    if(focusedEdge)visibleConnections.get(focusedEdge)?.hit.focus({preventScroll:true});
}
function formatMapEvidence(sources,observations=[]) {
  const records=new Map();
  for(const row of observations){
    if(!row.source_url)continue;
    if(!records.has(row.source_url))records.set(row.source_url,[]);
    const facts=[row.ip,row.hostname,row.mac,row.vendor,row.os].filter(Boolean).map(esc);
    const time=row.timestamp?'Observed '+esc(row.timestamp):'Observation time unknown';
    const recorded=row.recorded_at?' · Recorded '+esc(row.recorded_at):'';
    records.get(row.source_url).push(`<div class="meta">${facts.join(' · ')}<br>${time}${recorded}</div>`);
  }
  const versions=new Map(), rows=[];
  for(const source of sources){
    const key=source.kind==='device_configuration' && source.configuration_version;
    if(key && versions.has(key)){versions.get(key).push(source);continue;}
    const group=[source];
    if(key)versions.set(key,group);
    rows.push(group);
  }
  return rows.map(([first,...earlier])=>formatSource(first,(records.get(first.url)||[]).join(''))+(earlier.length?
    `<details class="source configuration-repeats"><summary>Same configuration · ${earlier.length} more</summary>${earlier.map(item=>formatSource(item)).join('')}</details>`:'')).join('');
}
function formatSource(source,details='') { const path=source.raw_url||source.url;const body=`<strong>${esc(source.label)}</strong><br><span class="meta">${esc(source.kind)}${!details&&source.timestamp?' · '+esc(source.timestamp):''}</span>${details}`; return path?`<a class="source" href="${esc(path)}" target="_blank" rel="noopener">${body}</a>`:`<div class="source">${body}</div>`; }
function formatBytes(value) { const n=Number(value||0); if(n<1024)return `${n} B`; if(n<1024*1024)return `${(n/1024).toFixed(1)} KiB`; return `${(n/1024/1024).toFixed(1)} MiB`; }
function showStoredLocation(location) { const browser=$('fileBrowser'); if(!location){browser.hidden=true; browser.innerHTML=''; return;} const files=location.files||[]; browser.hidden=false; browser.innerHTML=`<h3>${esc(location.label||location.folder)}</h3><div class="meta">${esc(location.folder||'')} · ${esc(location.status||'stored')}</div>${files.length?`<ul>${files.map(file=>`<li>${file.download_url?`<a href="${esc(file.download_url)}" target="_blank" rel="noopener">${esc(file.name)}</a>`:esc(file.name)} <span class="meta">(${formatBytes(file.size_bytes)} · ${esc(file.modified_at||'')})</span></li>`).join('')}</ul>`:'<div class="details-empty">No files are stored in this location.</div>'}`; }
async function loadStoredFiles() { try { const response=await fetch('/api/stored-files?limit=300'); const data=await response.json(); if(!response.ok)throw new Error(data.detail||'Stored files could not be loaded'); storedLocations=data.locations||[]; const select=$('fileNavigator'); select.innerHTML='<option value="">Browse stored files…</option>'+storedLocations.map((location,index)=>`<option value="${index}">${location.category==='scan'?'Scan':location.category==='device'?'Device config':'Nmap import'} · ${location.label} · ${location.folder}</option>`).join(''); return true } catch(error) { $('fileNavigator').innerHTML='<option value="">Stored files unavailable</option>'; return false } }
function wrapDetailsTables(root){root.querySelectorAll('table').forEach(table=>{if(table.parentElement?.classList.contains('table-wrap'))return;const wrapper=document.createElement('div');wrapper.className='table-wrap';wrapper.dataset.nctTableMode='contained';wrapper.setAttribute('role','region');wrapper.tabIndex=0;const heading=table.previousElementSibling?.textContent||'Selected object details';wrapper.setAttribute('aria-label',`${heading} table`);table.replaceWith(wrapper);wrapper.append(table)})}
function serviceObservedAddress(service){return String(service?.address||service?.ip||'').split('/')[0].trim()}
function interfaceObservedAddresses(item){return [...(item?.addresses||[]),item?.address].filter(Boolean).map(value=>String(value).split('/')[0].trim())}
function serviceExposureGroup(node,service){const address=serviceObservedAddress(service),interfaces=node.interfaces||[],addressMatches=address?interfaces.filter(item=>interfaceObservedAddresses(item).includes(address)):[],explicitInterface=String(service?.interface||service?.interface_name||'').trim(),explicitMatches=explicitInterface?addressMatches.filter(item=>[item.name,item.zone].filter(Boolean).map(String).includes(explicitInterface)):[],matched=explicitInterface?(explicitMatches.length===1?explicitMatches[0]:null):(addressMatches.length===1?addressMatches[0]:null),nodeAddresses=[node.ip,node.address,...(node.addresses||[])].filter(Boolean).map(value=>String(value).split('/')[0].trim()),isDevice=['device','gateway'].includes(node.kind);if(matched)return {key:`interface:${matched.name||matched.zone||'interface'}:${address}`,label:`${matched.zone||matched.name||'Interface'} · ${address}`,kind:'matched'};if(address&&nodeAddresses.includes(address)&&!isDevice)return {key:`address:${address}`,label:`Observed address · ${address}`,kind:'address'};return {key:'unmatched',label:'Interface / address not established',kind:'unmatched'};}
function serviceEvidenceMarkup(service){
  const groups=new Map();
  for(const source of Array.isArray(service.sources)?service.sources:[]){
    if(!source||![source.label,source.url,source.timestamp].some(value=>typeof value==='string'&&value.trim()))continue;
    const kind=String(source.kind||source.source_kind||'').toLowerCase();
    const name=['nmap','nmap_import','automated_nmap'].includes(kind)?'Nmap':
      ['arkime','arkime_session','arkime_sessions_import'].includes(kind)?'Arkime':
      ['device_configuration','configuration_output'].includes(kind)?'Device configuration':'Other evidence';
    const label=esc(source.label||kind||'Source evidence');
    const path=source.raw_url||source.url;
    let local=false;
    if(typeof path==='string'&&path.startsWith('/')&&!/[\x00-\x1f\x7f\\]/.test(path)){
      try{local=new URL(path,location.origin).origin===location.origin&&!path.startsWith('//')}catch{}
    }
    const link=local?`<a href="${esc(path)}" target="_blank" rel="noopener">${label}</a>`:label;
    const time=source.timestamp?`<div class="meta">${esc(source.timestamp)}</div>`:
      name==='Nmap'?'<div class="meta">Observation time unknown</div>':'';
    if(!groups.has(name))groups.set(name,[]);
    groups.get(name).push(`<li>${link}${time}</li>`);
  }
  if(!groups.size)return '<span class="meta">No source reference retained.</span>';
  return [...groups].map(([name,items])=>`<details class="service-sources"><summary>${name} (${items.length})</summary><ul>${items.join('')}</ul></details>`).join('');
}
function renderServiceGroups(node,services){if(!services.length)return'';const groups=new Map();for(const service of services){const group=serviceExposureGroup(node,service);if(!groups.has(group.key))groups.set(group.key,{...group,services:[]});groups.get(group.key).services.push(service);}const ordered=[...groups.values()].sort((a,b)=>(a.kind==='unmatched')-(b.kind==='unmatched')||a.label.localeCompare(b.label));return `<h3>Open services by interface / address</h3><p class="meta">Expand a source under each service to see its records.</p><div class="service-exposure-groups">${ordered.map(group=>`<section class="service-exposure-group ${group.kind}"><h4>${esc(group.label)}</h4>${group.kind==='unmatched'?'<p class="meta">NCT cannot confidently name the exposing interface.</p>':''}<table class="service-exposure-table" data-nct-table-mode="static"><thead><tr><th>Port / protocol</th><th>Service / product fingerprint</th><th>Evidence</th></tr></thead><tbody>${group.services.sort((a,b)=>(Number(a.port||0)-Number(b.port||0))||String(a.protocol||'').localeCompare(String(b.protocol||''))).map(service=>`<tr><td><strong>${esc(service.port??'—')}/${esc(service.protocol||'unknown')}</strong>${group.kind==='unmatched'&&serviceObservedAddress(service)?`<br><span class="meta">Observed address ${esc(serviceObservedAddress(service))}</span>`:''}</td><td><strong>${esc(service.service||'Unknown service')}</strong><br><span class="meta">${esc([service.product,service.version].filter(Boolean).join(' ')||'No product fingerprint')}</span></td><td>${serviceEvidenceMarkup(service)}</td></tr>`).join('')}</tbody></table></section>`).join('')}</div>`}
function showDetails(node,pane=$('details')) { if(!node)return;
  if(node.boundary_only){pane.innerHTML='<h2>Scope boundary</h2><p>Reviewed interface on infrastructure collected in another scope. Select All scopes to inspect the original report.</p>';return}
   const services=node.services||[],interfaces=node.interfaces||[],routes=node.routes||[],macs=node.mac_observations||[],topologyNeighbors=node.topology_observations||[],sources=node.sources||[],infrastructure=node.infrastructure_observations||[],isGroup=node.kind==='subnet'||node.kind==='subnet_group',isNetworkDevice=node.kind==='device'||node.kind==='gateway',deviceType=isNetworkDevice?networkDeviceType(node):'',observedCount=Number(node.host_count||0)+Number(node.infrastructure_count||0),needsScan=node.kind==='subnet'&&observedCount===0,addresses=node.addresses?.length?node.addresses.join(', '):(node.ip||node.network||node.address||'—'),zones=node.zone_names?.join(' / ')||node.zone; pane.innerHTML=`<h2>${esc(node.label)}</h2><div class="identity"><span class="badge">${esc(node.kind.replace('_',' '))}</span>${isNetworkDevice?`<span class="badge">${esc(node.role_label||(deviceType==='unknown'?'network device':deviceType))}</span><span class="badge">${esc(networkDeviceEvidence(node))} identity</span>`:node.role?`<span class="badge">${esc(node.role)}</span>`:''}${node.state?`<span class="badge">${esc(node.state)}</span>`:''}<div class="kv">${isNetworkDevice?`<span>Identification</span><strong>${esc(networkDeviceEvidenceLabel(node))}</strong>${node.role_label?`<span>Collection roles</span><strong>${esc(node.role_label)}</strong>`:''}${node.configuration_indicators?.length?`<span>Configuration evidence</span><strong>${esc(node.configuration_indicators.join(' · '))}</strong>`:''}`:''}<span>Address${node.addresses?.length>1?'es':''}</span><strong>${(node.addresses?.length?node.addresses:[addresses]).map(ip=>`<code>${esc(ip)}${globalThis.NCTQuick?.button(ip,mapNodeScope(node),mapDisplayScopes.get(node.scope_id))||''}</code>${node.addresses?.length>1&&node.address_ownership?.[ip]?' · '+esc(ownershipDetail(node.address_ownership[ip])):''}`).join('<br>')}</strong>${node.ownership?`<span>Network ownership</span><strong>${esc(ownershipDetail(node.ownership))}</strong>`:''}${zones?`<span>Config zone</span><strong>${esc(zones)}</strong>`:''}<span>${node.kind==='device'?'Collection scope':'Network Scope'}</span><strong>${esc(mapDisplayScopes.get(mapNodeScope(node))||'Unresolved')}</strong>${node.attached_scopes?.length?'<span>Reviewed interfaces</span><strong>'+esc(node.attached_scopes.map(id=>mapDisplayScopes.get(id)||'Unknown').join(', '))+'</strong>':''}<span>Hostname</span><strong>${esc(node.hostname||'—')}</strong><span>Vendor</span><strong>${esc(node.vendor||'—')}</strong>${mapEquipmentDetails(node)}<span>Primary / observed MAC</span><strong>${esc(node.mac||'—')}</strong><span>OS</span>${osIdentityHtml(node)}${node.platform?`<span>Platform</span><strong>${esc(node.platform)}</strong>`:''}${isGroup?`<span>Observed endpoints</span><strong>${esc(node.host_count||0)}</strong><span>Scanned devices</span><strong>${esc(node.infrastructure_count||0)}</strong>`:''}</div></div>${node.mac_conflict||node.hostname_conflict?'<div class="warning">Identity needs review. Compare the address and observation times under Evidence.</div>':''}${needsScan?'<div class="warning">This subnet is present in device configuration evidence but has no observed endpoints or scanned infrastructure devices. Network characterization is still needed.</div>':''}${isGroup&&node.host_count?`<div class="actions" style="margin-top:12px"><button id="toggleGroup">${expandedGroups.has(node.id)?'Collapse':'Expand'} ${node.host_count} endpoint${node.host_count===1?'':'s'}</button></div>`:''}${infrastructure.length?`<h3>Scanned infrastructure</h3><ul class="list">${infrastructure.map(item=>`<li><strong>${esc(item.label)}</strong> · <code>${esc(item.ip)}</code> · ${esc(item.role||'device')}${item.source_url?` · <a href="${esc(item.source_url)}" target="_blank" rel="noopener">${esc(item.source_label||'scan evidence')}</a>`:''}</li>`).join('')}</ul>`:''}${topologyNeighbors.length?`<h3>LLDP/CDP identity</h3><ul class="list">${topologyNeighbors.map(item=>`<li><strong>${esc((item.protocol||'neighbor').toUpperCase())}</strong>${item.neighbor_name?' · '+esc(item.neighbor_name):''}${item.local_interface?' · local '+esc(item.local_interface):''}${item.remote_port?' ↔ remote '+esc(item.remote_port):''}${item.chassis_id?' · chassis '+esc(item.chassis_id):''}${item.capabilities?' · '+esc(item.capabilities):''}</li>`).join('')}</ul>`:''}${renderServiceGroups(node,services)}${interfaces.length?`<h3>Interfaces</h3><ul class="list">${interfaces.map((i,index)=>`<li><button class="secondary map-interface-row" type="button" data-map-interface="${index}">${i.zone?`<strong>${esc(i.zone)}</strong> · `:''}${esc(i.name||'interface')} · ${esc(i.addresses?.join(', ')||i.address||'No IPv4 address')}${i.mac?` · MAC <code>${esc(i.mac)}</code>${i.mac_vendor?` · ${esc(i.mac_vendor)}`:''}`:''}</button></li>`).join('')}</ul>`:''}${routes.length?`<h3>Parsed routes</h3><ul class="list">${routes.map(r=>`<li>${esc(r.network)}${r.via?' via '+esc(r.via):' directly connected'}${r.interface?' · '+esc(r.interface):''}</li>`).join('')}</ul>`:''}${macs.length?`<h3>MAC evidence</h3><table><thead><tr><th>MAC / vendor</th><th>Observation</th><th>Source / time</th></tr></thead><tbody>${macs.map(m=>`<tr><td><code>${esc(m.mac)}</code><br><span class="meta">${esc(m.vendor||'Vendor unknown')}${m.vendor_source==='offline_nmap_oui'?' · offline OUI':m.vendor_source?' · source reported':''}</span></td><td>${m.ip?`<code>${esc(m.ip)}</code><br>`:''}${esc(m.protocol||'ethernet')} · ${esc(m.confidence||'observed')}${m.interface?`<br>${esc(m.interface)}`:''}${m.segment?`<br>${esc(m.segment)}`:''}${Number(m.packet_count)>1?`<br>${Number(m.packet_count)} packets`:''}</td><td>${m.source_url?`<a href="${esc(m.source_url)}" target="_blank" rel="noopener">${esc(m.source_label||m.source_kind)}</a>`:esc(m.source_label||m.source_kind||'—')}<br><span class="meta">${esc(m.last_observed||m.first_observed||'Observation time unknown')}</span></td></tr>`).join('')}</tbody></table>`:''}<h3>Evidence</h3>${sources.length?formatMapEvidence(sources,node.scan_observations):'<div class="details-empty">No evidence link is available.</div>'}`; wrapDetailsTables(pane);if(pane!==$('details'))return;bindInterfaceDetails(node,interfaces); const toggle=$('toggleGroup');if(toggle)toggle.onclick=()=>toggleGroup(node.id); }
function setGroupMode(id,mode) { if(mode==='collapsed')endpointModes.delete(id);else if(mode==='individual'||mode==='grouped'){endpointStyles.set(id,mode);endpointModes.set(id,mode);}refreshGroupPresentation(id); }
function toggleGroup(id) { toggleGroupVisibility(id); }
function activateNode(id) { selectMapNode(id,false); }
function activateGroupedHost(id) { clearEdgeSelection(false);selectedNodeIds.clear();selectedId=id;renderMap();showDetails(viewNodes.get(id)); }
const renderBaseDetails=showDetails;
showDetails=function(node) { renderBaseDetails(node);syncDetailsVisibility(true);if(node?.boundary_only)return;const groupKind=node&&(node.kind==='subnet'||node.kind==='subnet_group'),isDevice=node&&(node.kind==='device'||node.kind==='gateway'),isExternalEligible=node&&!groupKind&&node.kind!=='interface',isGroup=groupKind&&Number(node.host_count||0)>0,identity=$('details').querySelector('.identity');if(node){const presentation=document.createElement('div');presentation.className='endpoint-controls';if(isExternalEligible){const interfaces=wanInterfaces(node),selected=(wanAnchor?.nodeId===node.id?wanAnchor:secondaryWanAnchor?.nodeId===node.id?secondaryWanAnchor:null)?.interfaceIndex??suggestedWanInterface(node),isPrimary=externalWanGatewayId===node.id,isSecondary=externalWanGateways.some(item=>item.slot==='secondary'&&item.node_id===node.id);presentation.innerHTML=`<div style="grid-column:1/-1"><label for="wanInterface">WAN / outside interface</label><select id="wanInterface">${interfaces.map((iface,index)=>`<option value="${index}"${index===selected?' selected':''}>${esc(wanInterfaceLabel(iface,index))}</option>`).join('')}</select></div><button id="externalWanControl" class="secondary" style="grid-column:1/-1">${isPrimary?'Clear primary External WAN gateway':'Use as primary External WAN gateway'}</button><button id="secondaryWanControl" class="secondary" style="grid-column:1/-1">${isSecondary?'Clear secondary External WAN gateway':'Use as secondary External WAN gateway'}</button>${isDevice&&!isPrimary&&!isSecondary?`<button id="wanAnchorControl" class="secondary" style="grid-column:1/-1">${wanAnchor?.nodeId===node.id?'Clear WAN anchor':'Anchor WAN at top center'}</button>`:''}<button id="hideObjectControl" class="secondary" style="grid-column:1/-1">Hide this object</button><p class="meta" style="grid-column:1/-1;margin:0">The primary and secondary roles are shared map anchors and separate Reach entry points. They do not change collected evidence.</p>`;identity?.insertAdjacentElement('afterend',presentation);$('externalWanControl').onclick=()=>isPrimary?clearExternalWanGateway('primary'):setExternalWanGateway(node.id,$('wanInterface').value,'primary');$('secondaryWanControl').onclick=()=>isSecondary?clearExternalWanGateway('secondary'):setExternalWanGateway(node.id,$('wanInterface').value,'secondary');if($('wanAnchorControl'))$('wanAnchorControl').onclick=()=>wanAnchor?.nodeId===node.id?clearWanAnchor():setWanAnchor(node.id,$('wanInterface').value);$('hideObjectControl').onclick=()=>hideMapObjects([node.id]);}else{presentation.innerHTML='<button id="hideObjectControl" class="secondary" style="grid-column:1/-1">Hide this object</button><p class="meta" style="grid-column:1/-1;margin:0">Hidden objects remain in the evidence and can be restored from the Map list.</p>';identity?.insertAdjacentElement('afterend',presentation);$('hideObjectControl').onclick=()=>hideMapObjects([node.id]);}}if(!isGroup)return;const oldToggle=$('toggleGroup');if(oldToggle)oldToggle.closest('.actions')?.remove();const active=endpointModes.has(node.id),style=endpointStyle(node.id),sort=endpointSortModes.get(node.id)||defaultEndpointSort,controls=document.createElement('div');controls.className='endpoint-controls';controls.innerHTML=`<div><label for="groupStyle">Endpoint view</label><select id="groupStyle"><option value="grouped"${style==='grouped'?' selected':''}>Grouped inside subnet</option><option value="individual"${style==='individual'?' selected':''}>Individual connection lines</option></select></div><div><label for="groupVisibility">Endpoint visibility</label><button id="groupVisibility" class="secondary">${active?'Collapse':'Expand'} endpoints</button></div><div style="grid-column:1/-1"><label for="groupSort">Grouped sort and breakdown</label><select id="groupSort"${style==='grouped'?'':' disabled'}><option value="ip"${sort==='ip'?' selected':''}>IP address (one sorted pool)</option><option value="hostname"${sort==='hostname'?' selected':''}>Hostname</option><option value="os"${sort==='os'?' selected':''}>Operating system</option></select></div><p class="meta" style="grid-column:1/-1;margin:0">This presentation is local to the current analyst browser and does not change shared evidence or another analyst's view.</p>`;identity?.insertAdjacentElement('afterend',controls);
if(node.grouped_hosts?.length){
  const list=document.createElement('details'),title=document.createElement('summary');
  title.textContent='View all '+node.grouped_hosts.length+' listed hosts';
  list.append(title);
  list.ontoggle=()=>{
    if(!list.open||list.childElementCount>1)return;
    const hosts=document.createElement('div');
    hosts.style.cssText='display:grid;gap:4px;max-height:16rem;overflow:auto;overscroll-behavior:contain';
    for(const section of groupedEndpointSections(node))for(const host of section.hosts){
      const button=document.createElement('button');
      button.type='button';button.className='secondary';
      button.textContent=endpointRowLabel(host,node.endpoint_sort);
      button.onclick=()=>activateGroupedHost(host.id);
      hosts.append(button);
    }
    list.append(hosts);
  };
  controls.after(list);
}
$('groupStyle').onchange=event=>setGroupStyle(node.id,event.target.value);$('groupVisibility').onclick=()=>toggleGroupVisibility(node.id);$('groupSort').onchange=event=>{const before=capturePresentation();endpointSortModes.set(node.id,event.target.value);refreshGroupPresentation(node.id);commitHistorySnapshot(before,'endpoint sort');}; }
function appendSwitchDetails(node) { const ports=node?.switching?.ports||[],learned=node?.switching?.mac_table||[],observations=node?.switchport_observations||[];if(!ports.length&&!learned.length&&!observations.length)return;const section=document.createElement('section');section.className='switch-details';section.innerHTML=`${ports.length?`<h3>Switch ports</h3><table><thead><tr><th>Port</th><th>Mode / VLAN</th><th>Aggregation / neighbor</th></tr></thead><tbody>${ports.map(item=>`<tr><td>${esc(item.interface)}</td><td>${esc([item.mode,item.access_vlan!=null?`access ${item.access_vlan}`:null,item.native_vlan!=null?`native ${item.native_vlan}`:null,(item.allowed_vlans||[]).length?`allowed ${(item.allowed_vlans||[]).join(', ')}`:null].filter(Boolean).join(' · ')||'—')}</td><td>${esc([item.port_channel,item.neighbor,item.uplink?'uplink':null].filter(Boolean).join(' · ')||'—')}</td></tr>`).join('')}</tbody></table>`:''}${learned.length?`<h3>Learned forwarding entries</h3><table><thead><tr><th>MAC</th><th>VLAN</th><th>Port</th></tr></thead><tbody>${learned.slice(0,250).map(item=>`<tr><td><code>${esc(item.mac)}</code></td><td>${esc(item.vlan_id??'—')}</td><td>${esc(item.interface||'—')}</td></tr>`).join('')}</tbody></table>${learned.length>250?`<div class="meta">Showing 250 of ${learned.length} retained entries.</div>`:''}`:''}${observations.length?`<h3>Switch-port placement evidence</h3><ul class="list">${observations.map(item=>`<li><strong>${esc(item.switch_label||'Switch')}</strong> · ${esc(item.interface||'port unknown')}${item.vlan_id!=null?` · VLAN ${esc(item.vlan_id)}`:''} · <code>${esc(item.mac)}</code>${item.source_url?` · <a href="${esc(item.source_url)}" target="_blank" rel="noopener">evidence</a>`:''}</li>`).join('')}</ul>`:''}`;wrapDetailsTables(section);$('details').append(section); }
const renderSwitchDetailsBase=showDetails;showDetails=function(node){renderSwitchDetailsBase(node);appendSwitchDetails(node);};
const renderMissionRoleDetailsBase=showDetails;showDetails=function(node){renderMissionRoleDetailsBase(node);const roles=node?.mission_special_roles||[];if(!roles.length)return;const section=document.createElement('section');section.className='mission-role-details';section.dataset.guideContext='mission-special-role-details';section.tabIndex=0;section.innerHTML=`<h3>Mission Partner Identified Special Device Roles</h3><p class="meta">These are operator-recorded, scope-bound roles. They are identification records, not a recommendation or proof of live operation.</p><ul>${roles.map(role=>`<li><strong>${esc(role.role_label)}</strong> · <code>${esc(role.address)}</code> · ${esc(role.scope_label)}${role.device_label?` · ${esc(role.device_label)}`:''}<br><span class="meta">${(role.declared_ports||[]).length?`Known ports: ${esc(role.declared_ports.map(port=>[port,role.declared_port_names?.[port]].filter(Boolean).join(' · ')).join(', '))} · `:''}${(role.declared_services||[]).length?`Known services: ${esc(role.declared_services.join(', '))} · `:''}Declared by ${esc(role.declared_by||'operator')} · ${esc(role.declared_at||'time unavailable')}</span> · <a href="${esc(role.source_url)}">Review declaration</a></li>`).join('')}</ul>`;const identity=$('details').querySelector('.identity');if(identity&&['host','device','gateway'].includes(node.kind))identity.after(section);else $('details').append(section);};
const renderRouteFreeDetailsBase=showDetails;showDetails=function(node){renderRouteFreeDetailsBase(node);const pane=$('details');for(const heading of [...pane.querySelectorAll('h3')]){if(heading.textContent==='Interfaces')heading.textContent='Interface IP addresses';if(heading.textContent!=='Parsed routes')continue;const list=heading.nextElementSibling;if(list?.matches('ul.list'))list.remove();heading.remove();}};
function compactServicePorts(node){const ports=[...new Set((node?.services||[]).map(service=>`${service.port}/${service.protocol||'tcp'}`))];return ports.length?`${ports.slice(0,6).join(', ')}${ports.length>6?` +${ports.length-6} more`:''}`:'None reported';}
function openSelectedObjectDetails(){detailsSuppressed=false;toggleWorkspace(true);syncDetailsVisibility(true);requestAnimationFrame(()=>requestAnimationFrame(()=>{const pane=$('details'),target=pane.querySelector('.mission-role-details')||pane;target.focus({preventScroll:true});}));}
function mapNodeScope(node) {
  if(!node?.scope_id||node.scope_id==='unresolved')return null;
  const scopes=new Set([node.scope_id,node.collection_scope_id,...(node.scope_ids||[]),...(node.capture_scope_ids||[])].filter(Boolean));
  return scopes.size===1?node.scope_id:null;
}
function mapCommunicationTarget(node) {
  if(node?.boundary_only)return null;
  if(!['host','device','gateway'].includes(node?.kind))return null;
  if(!node.ip)return {reason:'Communications need an endpoint IP.'};
  if(!mapNodeScope(node))return {reason:'Communications need one known Network Scope for this IP.'};
  return {scope:node.scope_id,ip:node.ip};
}
function mapCommunicationButton(target,compact) {
  const button=document.createElement('button');
  button.type='button';button.className='secondary';
  button.id=compact?'summaryCommunications':'expandCommunications';
  button.textContent=(compact?'Communications · ':'Expand communications · ')+target.ip;
  button.onclick=()=>openCommunications(target.scope,target.ip);
  return button;
}
function appendEndpointContext(summary,node) {
  const target=mapCommunicationTarget(node);
  if(!target)return;
  const row=document.createElement('div');
  row.className='map-endpoint-context';
  if(target.scope)row.append((node.kind==='device'?'Collection scope · ':'Scope · ')+(mapDisplayScopes.get(target.scope)||'Unresolved'));
  // A single device may have declarations on several interface addresses.
  const declarations=(node.mission_special_roles||[]).filter(role=>role.role_label);
  const showAddress=declarations.some(role=>!target.ip||role.address!==target.ip);
  const labels=[...new Set(declarations.map(role=>showAddress
    ?role.role_label+' ('+(role.address||'IP unknown')+')':role.role_label))];
  if(labels.length){
    const roles=document.createElement('span');
    roles.className='declared-roles';
    const noun=showAddress?'declaration':'declared role';
    roles.textContent=labels.length+' '+noun+(labels.length===1?'':'s')+' · '+
      labels.slice(0,2).join(', ')+(labels.length>2?' +'+(labels.length-2)+' more':'');
    row.append(roles);
  }
  row.append(target.reason||mapCommunicationButton(target,true));
  if(node.ip&&globalThis.NCTQuick)row.insertAdjacentHTML('beforeend',NCTQuick.button(node.ip,target.scope,mapDisplayScopes.get(target.scope)));
  summary.append(row);
}
function renderSelectedObjectSummary(node,connection=null) {
  const summary=$('selectedObjectSummary');
  // The compact summary moves the canvas and the controls anchored to its corners.
  requestAnimationFrame(updateMapControlsCanvasBounds);
  const fullDetailsVisible=$('mapWorkspace').classList.contains('map-expanded')&&!detailsSuppressed;
  if((!node&&!connection)||fullDetailsVisible){summary.hidden=true;summary.innerHTML='';return;}
  let title,fields;
  if(connection){
    const {edge,source,target,left,right}=connection;
    const reports=(edge.connection_observations||[]).filter(item=>!item.trace_id);
    title=`${source?.label||'Unknown device'} ↔ ${target?.label||'Unknown device'}`;
    fields=[
      ['End A interface',reportedConnectionInterface(reports,'source').name||left?.interface||'Unknown'],
      ['End B interface',reportedConnectionInterface(reports,'target').name||right?.interface||'Unknown'],
      ['End A speed',connectionSpeed(left)||'Unknown'],
      ['End B speed',connectionSpeed(right)||'Unknown'],
    ];
    const review=reviewStyle(edge);
    if(reviewTransit(edge)&&!review?.compact)fields.unshift(['Connection review',review?.detail||'Open full details to confirm or dispute']);
    if(edge.linkEvidence){
      const kinds={arp_neighbor:'ARP',next_hop:'Next hop',transit_segment:'Transit',topology_neighbor:'Neighbor',subnet_membership:'Membership',directly_connected:'Interface'};
      const labels=[...new Set(edge.linkEvidence.map(e=>kinds[e.relation]))];
      fields.splice(-2,2,['Speed A ↔ B',fields.at(-2)[1]+' ↔ '+fields.at(-1)[1]],
        ['Evidence ('+edge.linkEvidence.length+')',labels.join(' · ')]);
    }
  }else{
    title=node.label||'Selected object';
    const addresses=node.addresses?.length?node.addresses.join(', '):(node.ip||node.network||node.address||'—');
    fields=[
      ['IP / network',node.ownership?addresses+' · '+ownershipLabel(node.ownership)+(node.ownership.exceptions?' (exceptions)':''):addresses,node.ownership?addresses+' · '+ownershipDetail(node.ownership):addresses],
      ['Hostname',node.hostname||'Not reported'],
      ['Ports',compactServicePorts(node)],
      ['Operating system',displayOs(node),osInferenceTitle(node)],
    ];
  }
  summary.hidden=false;
  summary.innerHTML=`<strong title="${esc(title)}">${esc(title)}</strong>
    ${fields.map(([label,value,hint=value])=>`<span class="compact-field">${label}<span title="${esc(hint)}">${esc(value)}</span></span>`).join('')}
    ${mapTrafficLink(connection?.edge.traffic_url)}
    <button id="openSelectedDetails" class="secondary" type="button">Open full details</button>`;
  const open=$('openSelectedDetails');
  open.onclick=openSelectedObjectDetails;
  if(!connection)appendEndpointContext(summary,node);
}
const renderFieldFeedbackDetailsBase=showDetails;showDetails=function(node){renderFieldFeedbackDetailsBase(node);const pane=$('details'),evidenceHeading=[...pane.querySelectorAll('h3')].find(heading=>heading.textContent==='Evidence');if(evidenceHeading){const disclosure=document.createElement('details'),summary=document.createElement('summary'),body=document.createElement('div');disclosure.className='object-evidence';summary.textContent=`Evidence (${(node?.sources||[]).length})`;body.className='object-evidence-body';let sibling=evidenceHeading.nextElementSibling;while(sibling&&(sibling.matches('.source')||sibling.matches('.details-empty'))){const next=sibling.nextElementSibling;body.append(sibling);sibling=next;}evidenceHeading.replaceWith(disclosure);disclosure.append(summary,body);}const roleControls=$('externalWanControl')?.closest('.endpoint-controls');if(roleControls){const disclosure=document.createElement('details'),summary=document.createElement('summary');disclosure.className='map-role-controls';summary.textContent='Map object actions and WAN / Reach roles';roleControls.before(disclosure);disclosure.append(summary,roleControls);}};
function validMapIpv4(value){const candidate=String(value||'').trim().split('/')[0],parts=candidate.split('.');return parts.length===4&&parts.every(part=>/^\d{1,3}$/.test(part)&&Number(part)>=0&&Number(part)<=255)?candidate:'';}
function validMapCidr(value){const candidate=String(value||'').trim(),pieces=candidate.split('/');return pieces.length===2&&validMapIpv4(pieces[0])&&/^\d{1,2}$/.test(pieces[1])&&Number(pieces[1])>=0&&Number(pieces[1])<=32?`${validMapIpv4(pieces[0])}/${Number(pieces[1])}`:'';}
function mapDeviceAddresses(node){const candidates=[node?.ip,node?.address,...(node?.addresses||[])];for(const item of node?.interfaces||[]){candidates.push(item?.address,...(item?.addresses||[]));}return [...new Set(candidates.map(validMapIpv4).filter(Boolean))].sort((left,right)=>left.localeCompare(right,undefined,{numeric:true}));}
function mapNodeHasNmapObservation(node){return Boolean((node?.scan_observations||[]).length||(node?.sources||[]).some(source=>['nmap_import','automated_nmap'].includes(source?.source_kind||source?.kind)));}
function mapScanPreparation(node){if(!node)return null;if(node.kind==='subnet'){const target=validMapCidr(node.network),observed=Number(node.host_count||0)+Number(node.infrastructure_count||0);if(!target||observed>0)return null;return{kind:'subnet',targets:[target],savedNetworkId:node.saved_network_cidr===target?String(node.saved_network_id||''):''};}if(!['device','gateway'].includes(node.kind)||mapNodeHasNmapObservation(node))return null;const targets=mapDeviceAddresses(node);return targets.length?{kind:'device',targets,savedNetworkId:''}:null;}
function mapScanHref(node,target,preparation){const url=new URL('/scans',location.origin);url.searchParams.set('map_target',target);url.searchParams.set('map_kind',preparation.kind);url.searchParams.set('map_label',String(node.label||target).slice(0,100));if(preparation.savedNetworkId)url.searchParams.set('map_saved_network_id',preparation.savedNetworkId);url.hash='scanBuilder';return `${url.pathname}${url.search}${url.hash}`;}
function appendMapScanPreparation(node){const preparation=mapScanPreparation(node);if(!preparation)return;const identity=$('details').querySelector('.identity'),section=document.createElement('section'),sources=(node.sources||[]).map(source=>source.source_label||source.label||source.filename||source.source_kind||source.kind).filter(Boolean);section.className='map-scan-preparation';section.dataset.mapScanPreparation='true';section.dataset.guideContext='map-scan-preparation';section.tabIndex=0;section.innerHTML=`<h3>Characterization gap</h3><p>No retained Nmap observation supports this ${preparation.kind}.</p><p class="meta">Retained source: ${esc(sources.slice(0,2).join(' · ')||'Map evidence without a named source')}</p>${preparation.targets.length>1?`<label for="mapScanAddress">Address to prepare</label><select id="mapScanAddress"><option value="">Choose one explicit address</option>${preparation.targets.map(target=>`<option value="${esc(target)}">${esc(target)}</option>`).join('')}</select>`:`<p>Target: <code>${esc(preparation.targets[0])}</code></p>`}<a id="prepareMapScan" class="map-scan-action" data-map-scan-preparation href="${preparation.targets.length===1?esc(mapScanHref(node,preparation.targets[0],preparation)):'#'}"${preparation.targets.length>1?' aria-disabled="true" tabindex="-1"':''}>Prepare scan in Nmap Scans</a><p class="meta">This opens a reviewed draft. It does not start or queue a scan. Mission Environment, authorization, interface, profile, and No-Strike checks still apply.</p>`;identity?.insertAdjacentElement('afterend',section);const select=$('mapScanAddress'),link=$('prepareMapScan');if(select&&link)select.onchange=()=>{const target=validMapIpv4(select.value);if(target){link.href=mapScanHref(node,target,preparation);link.removeAttribute('aria-disabled');link.removeAttribute('tabindex');}else{link.href='#';link.setAttribute('aria-disabled','true');link.setAttribute('tabindex','-1');}};}
const renderMapScanPreparationBase=showDetails;showDetails=function(node){renderMapScanPreparationBase(node);appendMapScanPreparation(node);};
const renderCommunicationBase=showDetails;
showDetails=function(node){
  renderCommunicationBase(node);
  const target=mapCommunicationTarget(node);
  if(!target)return;
  const control=target.reason?document.createElement('p'):mapCommunicationButton(target,false);
  if(target.reason){control.className='meta';control.textContent=target.reason}
  const pane=$('details'),heading=pane.querySelector('h2');
  if(heading)heading.after(control);else pane.prepend(control);
};
function applyFilter() { const query=$('search').value.trim().toLowerCase(),previous=searchMatches[searchIndex];searchMatches=[];document.querySelectorAll('[data-node]').forEach(group=>{const node=viewNodes.get(group.dataset.node),match=Boolean(query&&node&&matchesMapSearch(node,query));if(match)searchMatches.push(group.dataset.node);group.classList.toggle('search-match',match);group.classList.toggle('filtered',Boolean(query&&!match&&!isolateMatches));group.classList.toggle('isolated-out',Boolean(query&&!match&&isolateMatches));});const matches=new Set(searchMatches);document.querySelectorAll('[data-edge-source]').forEach(item=>{const related=matches.has(item.dataset.edgeSource)||matches.has(item.dataset.edgeTarget);item.classList.toggle('isolated-out',Boolean(query&&isolateMatches&&!related));});searchIndex=previous?searchMatches.indexOf(previous):-1;$('searchResultCount').textContent=query?`${searchMatches.length} result${searchMatches.length===1?'':'s'}`:'0 results';$('searchPrevious').disabled=!searchMatches.length;$('searchNext').disabled=!searchMatches.length;$('toggleIsolate').disabled=!query;$('toggleIsolate').setAttribute('aria-pressed',String(isolateMatches));$('toggleIsolate').textContent=isolateMatches?'Show all':'Isolate';$('toggleIsolate').title=isolateMatches?'Restore all devices, hosts, and connections':'Hide devices, hosts, and connections that do not match the current search'; }
function navigateSearch(direction) { if(!searchMatches.length)return;searchIndex=(searchIndex+direction+searchMatches.length)%searchMatches.length;focusMapNode(searchMatches[searchIndex]);$('searchResultCount').textContent=`${searchIndex+1} of ${searchMatches.length}`; }
async function performMapLoad() { $('refresh').disabled=true;$('retryMapLoad').hidden=true;setMapExportReady(mapSnapshotReady,mapSnapshotReady?'Refreshing current map data…':'Loading current map data for export…','warn');$('notice').hidden=false;$('notice').textContent='Reading saved Nmap, ARP, LLDP/CDP, and device-configuration evidence…';$('notice').className='';try { const [mapResponse,semanticResponse]=await Promise.all([fetch('/api/network-map'),fetch('/api/network-semantics/external-wan-gateway')]),data=await mapResponse.json(),semantic=await semanticResponse.json();if(!mapResponse.ok)throw new Error(data.detail||'Network map could not be loaded');if(!semanticResponse.ok)throw new Error(semantic.detail||'Shared network roles could not be loaded');if(!data||!Array.isArray(data.nodes)||!Array.isArray(data.edges)||!data.summary)throw new Error('Network map returned incomplete topology data');const hadConnection=Boolean(inspectedEdgeId);clearEdgeSelection(false);if(hadConnection)emptyDetails();topology=data;refreshMapScopes();applyExternalGatewaySemantics(semantic);const newlyParked=protectLockedLayoutFromNewObjects(),s=data.summary,deviceTotal=(s.devices||0)+(s.gateways||0),subnetTotal=s.subnets||0,hostTotal=s.hosts||0;$('deviceCount').textContent=deviceTotal;$('interfaceCount').textContent=s.interfaces||0;$('subnetCount').textContent=subnetTotal;$('hostCount').textContent=hostTotal;$('macObservationCount').textContent=s.mac_observations||0;$('arpNeighborCount').textContent=s.arp_neighbors||0;$('topologyNeighborCount').textContent=s.topology_neighbors||0;$('summaryCompact').textContent=`${deviceTotal} device${deviceTotal===1?'':'s'} · ${subnetTotal} subnet${subnetTotal===1?'':'s'} · ${hostTotal} host${hostTotal===1?'':'s'}`;$('notice').textContent=newlyParked?`${newlyParked} newly discovered map object${newlyParked===1?' was':'s were'} moved to the parking lot to protect the locked layout.`:'';$('notice').hidden=!newlyParked;$('notice').className='good';$('warnings').innerHTML=(data.warnings||[]).map(w=>`<div class="warning">${esc(w)}</div>`).join('');renderMap();if(!mapSnapshotReady&&!activeLayoutKey&&!manualPositions.size&&!manualDevices.size&&!reachFocus)fitMap();for(const id of [...selectedNodeIds])if(!viewNodes.has(id))selectedNodeIds.delete(id);if(selectedId&&viewNodes.has(selectedId))showDetails(viewNodes.get(selectedId));else if(selectedId){selectedId=null;emptyDetails();}updateSelectionVisuals();establishLayoutBaseline();syncLayoutDirtyState();lastSuccessfulMapSnapshot={topology:data,semantic};mapSnapshotReady=true;setMapExportReady(true,'Current map data is ready to export.','good');return true } catch(error){let restored=false;if(lastSuccessfulMapSnapshot){try{topology=withoutInterfaceReviews(lastSuccessfulMapSnapshot.topology);refreshMapScopes();applyExternalGatewaySemantics(lastSuccessfulMapSnapshot.semantic);renderMap();if($('details').querySelector('.interface-scope-review')||selectedId&&viewNodes.get(selectedId)?.kind==='device')emptyDetails();restored=true}catch(_){topology=null;}}else topology=null;mapSnapshotReady=restored;$('notice').hidden=false;$('notice').textContent=error.message;$('notice').className='bad';$('retryMapLoad').hidden=false;setMapExportReady(restored,restored?`${error.message} Exports still use the last successfully rendered map. Retry when ready.`:`${error.message} Choose Retry map data.`,restored?'warn':'bad');return false} finally{$('refresh').disabled=false;} }
let mapShortcutApplied=false,shortcutGroup=null,shortcutRow=null;
function focusGroupedShortcut(id,scope){
  const host=viewNodes.get(id);
  if(host?.kind!=='host'||mapNodeScope(host)!==scope)return false;
  const owners=[...groupHosts].filter(([key,hosts])=>currentPositions.has(key)&&hosts.some(h=>h.id===id));
  if(owners.length!==1)return false;
  const key=owners[0][0];
  if((endpointModes.get(key)||endpointStyle(key))!=='grouped')return false;
  // Restore a collapsed subnet on Clear. Leave manual expansion choices alone.
  if(!endpointModes.has(key))shortcutGroup=key;
  endpointModes.set(key,'grouped');
  $('search').value='';
  shortcutRow=id;
  activateGroupedHost(id);
  shortcutRow=null;
  // Stop automatic fitting even when already at 100%. Opening Details
  // resizes the canvas and can otherwise hide host rows at summary zoom.
  setZoom(Math.max(1,zoomLevel));
  requestAnimationFrame(()=>{
    if(selectedId!==id||$('mapScopeFilter').value!==scope)return;
    const row=Array.from($('map').querySelectorAll('[data-group-host]')).find(el=>el.dataset.groupHost===id);
    if(!row)return;
    const box=row.getBoundingClientRect(),canvas=$('mapCanvas'),bounds=canvas.getBoundingClientRect();
    alignMapPoint(canvas.scrollLeft+box.left+box.width/2-bounds.left-(canvas.mapInsetX||0),
      canvas.scrollTop+box.top+box.height/2-bounds.top-(canvas.mapInsetY||0));
  });
  return true;
}
function focusMapShortcut(){
  const params=new URLSearchParams(location.search),ip=params.get('mapIP'),scope=params.get('mapScope');
  if(!ip||mapShortcutApplied)return;
  mapShortcutApplied=true;
  $('search').value='='+ip;
  renderMap();
  if(scope&&scope===$('mapScopeFilter').value&&searchMatches.length===1){
    const id=searchMatches[0];
    if(focusGroupedShortcut(id,scope))return;
    requestAnimationFrame(()=>{if(searchMatches.includes(id)&&$('mapScopeFilter').value===scope)focusMapNode(id)});
  }else{
    $('notice').hidden=false;$('notice').className='warn';
    $('notice').textContent=searchMatches.length>1?'Multiple visible devices match this IP. Choose a highlighted device.':'No visible Map device matches this IP in the selected scope. Check parked or hidden objects and scope assignments.';
  }
}
async function loadMap() {
  if(mapLoadPromise)return mapLoadPromise;
  const pending=performMapLoad().then(async loaded=>{
    if(loaded&&new URLSearchParams(location.search).has('mapIP')){
      // The saved view can arrive after topology and change endpoint mode.
      await namedLayoutsReady;
      focusMapShortcut();
    }
    if(loaded&&typeof refreshMapCaptureNetworkChoices==='function')refreshMapCaptureNetworkChoices();
    return loaded;
  });
  mapLoadPromise=pending;
  try{return await pending}
  finally{if(mapLoadPromise===pending)mapLoadPromise=null;}
}
function setAllEndpointVisibility(expanded) { const before=capturePresentation();buildGroups();endpointModes.clear();groupScrollRows.clear();if(expanded)for(const [id,hosts] of groupHosts)if(hosts.length)endpointModes.set(id,endpointStyle(id));renderMap();commitHistorySnapshot(before,expanded?'expand all endpoints':'collapse all endpoints'); }
function syncExpandedDetailsBounds() { const shell=document.querySelector('.map-shell'),canvas=$('mapCanvas');if(shell&&canvas)shell.style.setProperty('--canvas-top',`${canvas.offsetTop}px`); }
function syncDetailsVisibility(reflow=false) { const workspace=document.querySelector('.workspace'),node=viewNodes.get(selectedId),connection=visibleConnections.get(inspectedEdgeId),hasSelection=Boolean(connection||node),wasHidden=workspace.classList.contains('details-empty')||workspace.classList.contains('details-collapsed'),hidden=detailsSuppressed||!hasSelection,button=$('toggleDetails');workspace.classList.toggle('details-empty',!hasSelection);workspace.classList.toggle('details-collapsed',detailsSuppressed);button.textContent=detailsSuppressed?'Show details':hasSelection?'Hide details':'Details: Auto';button.setAttribute('aria-pressed',String(detailsSuppressed));button.title=detailsSuppressed?'Allow details to open when an object is selected':'Keep details hidden, including for selected objects';renderSelectedObjectSummary(node,connection);if(reflow&&hidden!==wasHidden)requestAnimationFrame(()=>{syncExpandedDetailsBounds();updateMinimapViewport();updateWanUplinkGeometry();});else requestAnimationFrame(syncExpandedDetailsBounds); }
function toggleDetailsVisibility(force=null) { detailsSuppressed=force===null?!detailsSuppressed:!Boolean(force);syncDetailsVisibility(true); }
function toggleWorkspace(force=null) { const workspace=$('mapWorkspace'),shell=document.querySelector('.map-shell'),details=$('details'),button=$('toggleWorkspace'),fitButton=$('zoomFit'),mapControlsButton=$('toggleMapControls'),editButton=$('toggleEditMode'),layoutGrid=$('layoutControlGrid'),scaleControls=document.querySelector('.zoom-controls'),expandedControls=$('expandedWorkspaceControls'),expanded=force===null?!workspace.classList.contains('map-expanded'):Boolean(force);if(!expanded){preserveLockedNodePositions();expandedMapExtent={...mapSize};}workspace.classList.toggle('map-expanded',expanded);document.body.classList.toggle('map-expanded',expanded);button.setAttribute('aria-pressed',String(expanded));if(expanded){button.textContent='↙';button.setAttribute('aria-label','Exit expanded workspace');button.title='Exit expanded workspace';expandedControls.hidden=false;
    $('featureControlGrid').prepend($('layoutPreset'),$('openPresets'),$('arrangeUnlocked'));
    expandedControls.append(fitButton,mapControlsButton,button);scaleControls.insertBefore(editButton,$('detailLevel'));shell.appendChild(details);syncExpandedDetailsBounds();}else{button.textContent='↗';button.setAttribute('aria-label','Expand workspace');button.title='Expand workspace';scaleControls.insertBefore(fitButton,$('gridSnap'));scaleControls.insertBefore(mapControlsButton,$('toggleLegend'));layoutGrid.prepend($('layoutPreset'),$('openPresets'),$('arrangeUnlocked'));
    layoutGrid.insertBefore(editButton,$('layoutPreset'));scaleControls.append(button);expandedControls.hidden=true;workspace.appendChild(details);}syncDetailsVisibility(false);requestAnimationFrame(()=>{syncExpandedDetailsBounds();renderMap();updateMapControlsCanvasBounds();fitMap();}); }
  function selectedEdgeIsOrthogonal() { const element=[...document.querySelectorAll('.edge-hit')].find(item=>item.dataset.edgeId===selectedEdgeId);return element?.dataset.edgeStyle==='orthogonal'; }
  function handleMapKeydown(event) {
    if($('technicalMap')?.open||$('techScopeChooser')?.open||$('ipQuick')?.open||$('communicationMap')?.open)return;
    if(document.getElementById('communicationMap')?.open||$('manualDeviceDialog').open||$('mapPresets').open||$('mapLineGroup').open)return;
    const editing=/INPUT|SELECT|TEXTAREA/.test(event.target.tagName)||event.target.isContentEditable,key=event.key.toLowerCase();if(editing)return;
    if(event.key==='Escape'){if(!$('mapContextMenu').hidden){hideContextMenu();return;}if(lassoMode){setLassoMode(false);return;}if(selectedAnnotationId){clearAnnotationSelection(true);return;}if(inspectedEdgeId||selectedEdgeId){clearMapSelection();renderMap();return;}if(selectedId||selectedNodeIds.size){clearMapSelection();return;}if(document.body.classList.contains('map-expanded'))toggleWorkspace(false);return;}
    if(event.key==='+'||event.key==='='){event.preventDefault();setZoom(zoomLevel+.1);return;}if(event.key==='-'){event.preventDefault();setZoom(zoomLevel-.1);return;}if(key==='f'&&!event.shiftKey){event.preventDefault();selectedNodeIds.size?fitSelectedNodes():fitMap();return;}if(key==='l'&&!event.shiftKey&&selectedNodeIds.size){event.preventDefault();toggleSelectedLocks();return;}
    if(!editMode)return;
    if(selectedAnnotationId&&(event.key==='Delete'||event.key==='Backspace')){event.preventDefault();deleteSelectedAnnotation();return;}
    if((event.ctrlKey||event.metaKey)&&key==='z'){event.preventDefault();event.shiftKey?redoPresentation():undoPresentation();return;}if((event.ctrlKey||event.metaKey)&&key==='y'){event.preventDefault();redoPresentation();return;}
    if(selectedEdgeId&&selectedEdgeIsOrthogonal()&&['a','v','h','c'].includes(key)){event.preventDefault();if(key==='a')setSelectedEdgeDirection('auto');else if(key==='v')setSelectedEdgeDirection('vertical');else if(key==='h')setSelectedEdgeDirection('horizontal');else centerSelectedEdgeBend();return;}
    if(event.shiftKey&&key==='r'&&selectedNodeIds.size>1){event.preventDefault();alignSelection('row');return;}if(event.shiftKey&&key==='c'&&selectedNodeIds.size>1){event.preventDefault();alignSelection('column');return;}
    if(key==='g'){event.preventDefault();const values=[0,20,40],next=values[(values.indexOf(gridSize)+1)%values.length];$('gridSnap').value=String(next);$('gridSnap').dispatchEvent(new Event('change'));return;}if(key==='b'){event.preventDefault();setLassoMode(!lassoMode);return;}
    const arrows={ArrowLeft:[-1,0],ArrowRight:[1,0],ArrowUp:[0,-1],ArrowDown:[0,1]};if(arrows[event.key]&&selectedNodeIds.size){event.preventDefault();const step=event.shiftKey?1:(gridSize||10);nudgeSelection(arrows[event.key][0]*step,arrows[event.key][1]*step,event.shiftKey);}
  }
$('refresh').onclick=loadMap;
$('retryMapLoad').onclick=loadMap;
$('exportMapSvg').onclick=exportMapImage;
$('exportMapJson').onclick=exportMapData;
$('exportMapFull').onclick=exportFullMapData;
$('mapFileScope').onchange=()=>{$('mapScopeFilter').value=$('mapFileScope').value;$('mapScopeFilter').onchange()};
function clearMapShortcut(reset){
  const url=new URL(location.href);
  if(!url.searchParams.has('mapIP'))return;
  if(shortcutGroup!==null){
    if(endpointModes.get(shortcutGroup)==='grouped')endpointModes.delete(shortcutGroup);
    shortcutGroup=null;
  }
  url.searchParams.delete('mapIP');history.replaceState(history.state,'',url);
  if(reset)$('search').value='';
}
$('search').oninput=()=>{clearMapShortcut(false);searchIndex=-1;renderMap();};
$('clear').onclick=()=>{clearMapShortcut(false);$('search').value='';searchIndex=-1;isolateMatches=false;renderMap();};
$('searchPrevious').onclick=()=>navigateSearch(-1);$('searchNext').onclick=()=>navigateSearch(1);$('toggleIsolate').onclick=()=>{isolateMatches=!isolateMatches;applyFilter();updateWanUplinkGeometry();};
$('zoomOut').onclick=()=>setZoom(zoomLevel-.1);$('zoomReset').onclick=()=>{setZoom(1);requestAnimationFrame(centerMap);};$('zoomIn').onclick=()=>setZoom(zoomLevel+.1);$('zoomFit').onclick=fitMap;$('toggleLasso').onclick=()=>setLassoMode(!lassoMode);
$('undoLayout').onclick=undoPresentation;$('redoLayout').onclick=redoPresentation;
$('layoutPreset').onchange=event=>{const before=capturePresentation();
  switchDisplay(event.target.value);
  // Joined frames force a gateway below its subnet. An explicit structural
  // preset needs independent boxes. Undo restores the prior grouping too.
  if(layoutMode!=='grid')gatewayGrouping=$('gatewayGrouping').value='separate';
  clearUnlockedManualPositions(currentPositions.keys());
  renderMap();requestAnimationFrame(fitMap);commitHistorySnapshot(before,'layout preset');};
$('arrangeUnlocked').onclick=()=>{
  if(!editMode||layoutSaveBlocks('arranging the Map'))return;
  const before=capturePresentation();
  const ids=[...currentPositions.keys()].filter(id=>!currentNodeElements.get(id)?.classList.contains('isolated-out'));
  clearUnlockedManualPositions(ids);
  renderMap();requestAnimationFrame(fitMap);
  commitHistorySnapshot(before,'arrange unlocked objects');
};
  const performResetLayout=()=>{const before=capturePresentation();manualPositions.clear();groupedSizes.clear();edgeRoutes.clear();annotations.clear();manualDevices.clear();endpointTypes.clear();refreshMapScopes();lockedNodeIds.clear();hiddenNodeIds.clear();parkedNodeIds.clear();layoutBaselineNodeIds.clear();for(const id of topologyParkingUnitIds())layoutBaselineNodeIds.add(id);protectLockedLayout=false;selectedEdgeId=null;selectedAnnotationId=null;if(!externalWanGatewayId)wanAnchor=null;renderMap();requestAnimationFrame(centerMap);commitHistorySnapshot(before,'reset layout');};
  $('resetLayout').onclick=()=>{if(layoutSaveBlocks('resetting the layout'))return;if(workingLayoutDirty){openUnsavedLayoutDialog('Resetting clears manual cards, notes, positions, locks and routes from this working layout. Use Arrange unlocked to keep cards and locks.',performResetLayout);return;}if(confirm('Reset this working layout and clear manual cards, notes, positions, locks and routes? Use Arrange unlocked to keep cards and locks.'))performResetLayout();};
$('mapScopeFilter').onchange=()=>{
  globalThis.NCTViewing?.choose($('mapScopeFilter'));
  clearMapShortcut(true);
  const url=new URL(location.href),value=$('mapScopeFilter').value;
  if(value)url.searchParams.set('mapScope',value);else url.searchParams.delete('mapScope');
  history.replaceState(history.state,'',url);
  applyMapScope();
};
window.addEventListener('popstate',()=>{
  if(!mapSnapshotReady)return;
  const scope=globalThis.NCTViewing?.selected('mapScope')??new URLSearchParams(location.search).get('mapScope')??'';
  if(scope===$('mapScopeFilter').value&&scope===$('mapFileScope').value)return;
  refreshMapScopes();
  applyMapScope();
});
function applyMapScope(){
  $('mapFileScope').value=$('mapScopeFilter').value;
  globalThis.NCTViewing?.show($('mapScopeFilter'));
  globalThis.NCTViewing?.show($('mapFileScope'));
  updateMapExportSummary();
  vlanFocus.board.reset();if(typeof clearMapCaptureComparison==='function')clearMapCaptureComparison();selectedNodeIds.clear();selectedId=null;inspectedEdgeId=null;emptyDetails();renderMap();requestAnimationFrame(fitMap);};
$('overlayMode').onchange=event=>{const before=capturePresentation();overlayMode=event.target.value;renderMap();updateOverlayLegend();commitHistorySnapshot(before,'analytical overlay');};
  $('edgeStyle').onchange=event=>{const before=capturePresentation();edgeStyle=event.target.value;legacyLines=false;rememberLineChoice();renderMap();commitHistorySnapshot(before,'connection line style');};
  $('gatewayGrouping').onchange=event=>{const before=capturePresentation();gatewayGrouping=event.target.value==='separate'?'separate':'joined';renderMap();commitHistorySnapshot(before,gatewayGrouping==='joined'?'join gateway groups':'separate gateway groups');};
  $('wanGatewayPresentation').onchange=event=>{const before=capturePresentation();wanGatewayPresentation=event.target.value==='top'?'top':'portal';manualPositions.delete(externalWanGatewayId);renderMap();requestAnimationFrame(fitMap);commitHistorySnapshot(before,wanGatewayPresentation==='top'?'top-anchor WAN gateway':'portal WAN gateway');};
  $('transitVisibility').onchange=event=>{const before=capturePresentation();showPointToPointTransit=event.target.value==='show';renderMap();commitHistorySnapshot(before,showPointToPointTransit?'show point-to-point labels':'hide point-to-point labels');};
  $('gridSnap').onchange=event=>{const before=capturePresentation();gridSize=[20,40].includes(Number(event.target.value))?Number(event.target.value):0;if(gridSize)snapUnlockedPositions();renderMap();commitHistorySnapshot(before,gridSize?`${gridSize} pixel grid`:'grid off');};
  $('lineMagnet').onchange=event=>{const before=capturePresentation();lineMagnet=event.target.value!=='off';commitHistorySnapshot(before,lineMagnet?'line magnets on':'line magnets off');};
$('savedLayouts').onchange=()=>{const item=selectedNamedLayout();refreshNamedLayouts(item?layoutKey(item):'');};$('saveLayout').onclick=saveNamedLayout;$('saveCurrentLayout').onclick=()=>overwriteCurrentLayout();$('discardLayoutChanges').onclick=()=>discardLayoutChanges();$('loadLayout').onclick=loadNamedLayout;$('setDefaultLayout').onclick=setSelectedLayoutDefault;$('deleteLayout').onclick=deleteNamedLayout;$('shareLayout').onclick=publishSelectedLayout;
$('layoutName').oninput=event=>{$('expandedLayoutName').value=event.target.value;updateLayoutWorkspaceStatus();};$('expandedLayoutName').oninput=event=>{$('layoutName').value=event.target.value;};$('expandedSaveAsNew').onclick=saveNamedLayout;$('expandedSaveCurrent').onclick=()=>overwriteCurrentLayout();$('expandedAddText').onclick=()=>{if(!editMode)setEditMode(true);addAnnotation('label');};$('expandedAddBox').onclick=()=>{if(!editMode)setEditMode(true);addAnnotation('rectangle');};$('expandedAddEllipse').onclick=()=>{if(!editMode)setEditMode(true);addAnnotation('ellipse');};$('reviewHiddenObjects').onclick=()=>{const panel=$('hiddenObjectsPanel');if(panel.hidden){$('notice').hidden=false;$('notice').textContent='No map objects are hidden.';$('notice').className='good';return;}panel.open=true;panel.scrollIntoView({block:'nearest'});};
$('expandAll').onclick=()=>setAllEndpointVisibility(true);$('collapseAll').onclick=()=>setAllEndpointVisibility(false);
$('endpointSort').onchange=event=>{const before=capturePresentation();defaultEndpointSort=event.target.value;for(const id of groupHosts.keys())endpointSortModes.set(id,defaultEndpointSort);renderMap();commitHistorySnapshot(before,'endpoint sort');};
$('workspaceSize').onchange=event=>{const before=capturePresentation();workspaceAreaScale=Number(event.target.value)||1;renderMap();setZoom(1);requestAnimationFrame(centerMap);commitHistorySnapshot(before,'workspace size');};
  $('clearSelection').onclick=clearMapSelection;$('fitSelection').onclick=fitSelectedNodes;$('toggleSelectionLock').onclick=toggleSelectedLocks;$('alignRow').onclick=()=>alignSelection('row');$('alignColumn').onclick=()=>alignSelection('column');$('distributeSelection').onclick=distributeSelectedNodes;$('arrangeSelection').onclick=arrangeSelectedNodes;$('hideSelection').onclick=()=>hideMapObjects([...selectedNodeIds]);$('parkSelection').onclick=()=>parkMapObjects([...selectedNodeIds]);$('restoreAllHidden').onclick=restoreAllHiddenObjects;$('edgeRouteStyle').onchange=event=>setSelectedEdgeStyle(event.target.value);$('edgeDirection').onchange=event=>setSelectedEdgeDirection(event.target.value);$('centerEdgeBend').onclick=centerSelectedEdgeBend;$('clearEdgeSelection').onclick=()=>clearEdgeSelection(true);$('addText').onclick=()=>addAnnotation('label');$('addBox').onclick=()=>addAnnotation('rectangle');$('addEllipse').onclick=()=>addAnnotation('ellipse');let annotationTextStart='';$('annotationText').onfocus=event=>{annotationTextStart=event.target.value;};$('annotationText').onchange=event=>editSelectedAnnotation('text',event.target.value.trim()||'Annotation');$('annotationText').onkeydown=event=>{if(event.key==='Enter'){event.preventDefault();editSelectedAnnotation('text',event.target.value.trim()||'Annotation');event.target.blur();}else if(event.key==='Escape'){event.preventDefault();event.target.value=annotationTextStart;event.target.blur();$('mapCanvas').focus();}};$('selectedAnnotationColor').onchange=event=>editSelectedAnnotation('color',event.target.value);$('annotationShape').onchange=event=>editSelectedAnnotation('type',event.target.value);$('annotationRotation').onchange=event=>editSelectedAnnotation('angle',event.target.value);$('mergeAnnotations').onclick=mergeOverlappingAnnotations;$('deleteAnnotation').onclick=deleteSelectedAnnotation;$('clearAnnotationSelection').onclick=()=>clearAnnotationSelection(true);
$('addManualDevice').onclick=()=>manualCards.open();
  $('toggleEditMode').onclick=()=>setEditMode(!editMode);$('finishEditMode').onclick=()=>setEditMode(false);$('startBlankMap').onclick=startBlankMap;$('parkAllUnlocked').onclick=parkAllUnlockedObjects;$('placeAllParked').onclick=placeAllParkedObjects;$('toggleMinimap').onclick=()=>setMinimapVisibility(!minimapVisible);$('minimapSize').onchange=event=>setMinimapSize(event.target.value);$('toggleWorkspace').onclick=()=>toggleWorkspace();$('toggleDetails').onclick=()=>toggleDetailsVisibility();$('toggleMapControls').onclick=()=>setMapControlsVisibility($('mapControlSidebar').hidden);$('closeMapControls').onclick=()=>setMapControlsVisibility(false);$('toggleLegend').onclick=()=>setLegendVisibility($('mapLegendOverlay').hidden);
$('unsavedOverwrite').onclick=()=>saveBeforeLayoutTransition(true);$('unsavedSaveAsNew').onclick=()=>saveBeforeLayoutTransition(false);$('unsavedDiscard').onclick=()=>{if(discardLayoutChanges(true))continuePendingLayoutTransition();};$('unsavedStay').onclick=closeUnsavedLayoutDialog;$('unsavedLayoutDialog').addEventListener('cancel',event=>{event.preventDefault();closeUnsavedLayoutDialog();});
document.querySelectorAll('[data-context-action]').forEach(button=>button.onclick=()=>runContextAction(button.dataset.contextAction));document.addEventListener('pointerdown',event=>{if(!event.target.closest?.('#mapContextMenu'))hideContextMenu();});document.addEventListener('keydown',handleMapKeydown);
document.addEventListener('click',event=>{const link=event.target.closest?.('a[href]');if((!workingLayoutDirty&&!layoutSaveInFlight)||!link||link.target==='_blank'||link.hasAttribute('download'))return;const destination=new URL(link.href,location.href);if(destination.origin!==location.origin||destination.pathname===location.pathname&&destination.search===location.search&&destination.hash===location.hash)return;event.preventDefault();event.stopImmediatePropagation();if(layoutSaveBlocks('leaving Map'))return;openUnsavedLayoutDialog(`Leaving Map for ${link.textContent.trim()||destination.pathname} will leave the current edited map.`,()=>{workingLayoutDirty=false;location.href=destination.href;});},true);
window.addEventListener('beforeunload',event=>{if(!workingLayoutDirty)return;event.preventDefault();event.returnValue='';});
$('fileNavigator').onchange=()=>showStoredLocation(storedLocations[Number($('fileNavigator').value)]);$('exitReachFocus').onclick=exitReachFocus;enableCanvasNavigation();enableMapControlsDragging();initializeMapControlsCorner();$('mapCanvas').addEventListener('scroll',updateWanUplinkGeometry,{passive:true});setMinimapVisibility(true);setMinimapSize('medium');setMapControlsVisibility(false);setLegendVisibility(false);readReachFocus();setupPresets();const namedLayoutsReady=initializeNamedLayouts();updateOverlayLegend();updateHistoryButtons();syncDetailsVisibility(false);let mapWorkspaceReady=true,mapActivationRevision=0,mapActivationTask='',mapActivationPromise=null;const mapLoadedTasks=new Set();
function currentMapTask(){return(location.hash||'#mapWorkspace').slice(1)}
async function activateMapTask(revision=mapActivationRevision){if(!mapWorkspaceReady)return;const task=currentMapTask();if(mapLoadedTasks.has(task))return;let loaded=false;if(task==='mapFilesPanel'){const [filesLoaded,topologyLoaded]=await Promise.all([loadStoredFiles(),mapSnapshotReady?Promise.resolve(true):loadMap()]);loaded=filesLoaded&&topologyLoaded;if(topologyLoaded)mapLoadedTasks.add('mapWorkspace');}else loaded=mapSnapshotReady?true:await loadMap();if(loaded&&revision===mapActivationRevision&&task===currentMapTask())mapLoadedTasks.add(task)}
async function requestMapTaskActivation(){const task=currentMapTask();if(mapActivationPromise&&mapActivationTask===task)return mapActivationPromise;const revision=++mapActivationRevision,pending=(async()=>{try{await activateMapTask(revision)}catch(error){if(task!==currentMapTask())return;$('notice').hidden=false;$('notice').textContent=error.message;$('notice').className='bad'}})();mapActivationTask=task;mapActivationPromise=pending;try{return await pending}finally{if(mapActivationPromise===pending){mapActivationPromise=null;mapActivationTask=''}}}
window.addEventListener('nct:taskchange',requestMapTaskActivation);requestMapTaskActivation();
// The Guide and task navigation can resize the canvas without a window event.
new ResizeObserver(([entry])=>{
  const canvas=entry.target;
  if(!canvas.clientWidth||!canvas.clientHeight)return;
  const expanded=document.body.classList.contains('map-expanded');
  if(expanded)syncExpandedDetailsBounds();
  updateMapControlsCanvasBounds();
  if(mapSnapshotReady&&autoFitMap)fitBounds(currentContentBounds(),fitCeiling);
}).observe($('mapCanvas'));
</script>
<style>
  .capture-coverage { margin:8px 0; padding:12px; max-height:40vh; overflow:auto; }
  .capture-coverage[hidden] { display:none; }
  .map-control-sidebar .capture-coverage { max-height:none; overflow:visible; }
  .capture-coverage h2 { margin:0; }
  .capture-coverage details { margin-top:8px; }
  .capture-coverage summary { cursor:pointer; }
  .capture-coverage .capture-form { display:grid; grid-template-columns:repeat(auto-fit,minmax(min(100%,188px),1fr)); gap:8px; margin:8px 0; }
  .capture-form label { display:grid; gap:3px; min-width:0; }
  .capture-form :is(input,select) { width:100%; min-width:0; }
  .capture-form .capture-wide { grid-column:1/-1; }
  #mapCaptureFeeds { display:flex; gap:5px; flex-wrap:wrap; }
  #mapCaptureFeeds button { max-width:100%; white-space:normal; }
  #mapCaptureDetail,#mapCaptureComparison { overflow-wrap:anywhere; }
  .capture-marker { cursor:pointer; }
  .capture-marker circle { fill:var(--panel); stroke:var(--accent); stroke-width:2px; }
  .capture-marker text { fill:var(--text); font-size:12px; font-weight:700; }
  .capture-marker:focus circle { stroke:var(--gateway); stroke-width:4px; }
</style>
<script>
const mapCaptureLayer={
  placements:[], open:false, handoff:false, scope:null, request:0, active:null, comparison:null,
  comparisonRequest:0,
  root:document.getElementById('mapCaptureTemplate')?.content.firstElementChild,
};

function mapCaptureDeviceIndex(nodes,placements) {
  const runs=new Set(placements.filter(item=>item.device_interface).map(item=>item.device_run_id).filter(Boolean));
  const devices=new Map();
  if(!runs.size)return devices;
  for(const node of nodes){
    if(!['device','gateway'].includes(node.kind))continue;
    for(const run of node.device_configuration_run_ids||[]){
      if(!runs.has(run))continue;
      if(!devices.has(run))devices.set(run,node.id);
      else if(devices.get(run)!==node.id)devices.set(run,null);
    }
  }
  return devices;
}
function mapCaptureTopology(base) {
  if(!base||overlayMode!=='capture')return base;
  const placements=mapCaptureLayer.placements.filter(item=>item.status==='Reviewed placement'&&item.session);
  const comparison=mapCaptureLayer.comparison;
  if(!placements.length&&!comparison)return base;
  const nodes=new Map(base.nodes.map(node=>[node.id,node])),edges=base.edges.slice();
  const devices=mapCaptureDeviceIndex(base.nodes,placements);
  for(const placement of placements){
    const {session,local_endpoint,network}=placement;
    const subnet='subnet:'+session.scope_id+':'+network,hasSubnet=nodes.has(subnet);
    const device=placement.device_interface&&nodes.get(devices.get(placement.device_run_id));
    if(device){
      const capture_placements=[...(device.capture_placements||[]),placement];
      const scopes=new Set(device.capture_scope_ids||[]);
      if(hasSubnet)scopes.add(session.scope_id);
      const capture_scope_ids=[...scopes];
      nodes.set(device.id,{...device,capture_placements,capture_scope_ids,
        role_label:capture_scope_ids.length>1?'Multi-scope device':device.role_label});
      if(hasSubnet){
        const selection=JSON.stringify({kind:'placement',feed_id:placement.feed_id,
          scope_id:session.scope_id,revision:placement.revision,
          saved_network_id:placement.saved_network_id,device_id:device.id});
        edges.push({id:'capture-attachment:'+placement.feed_id,source:device.id,target:subnet,
          relation:'reviewed_scope_attachment',label:'Reviewed interface attachment',confidence:'reviewed',
          interface_label:placement.device_interface,source_interface:placement.device_interface,
          traffic_url:'/network-map/traffic?'+new URLSearchParams({selection}),
          connection_observations:[{source_interface:placement.device_interface,
            source:{label:'Saved device configuration',url:mapCaptureDeviceSource(placement)}}]});
      }
    }
    if(!hasSubnet||!local_endpoint)continue;
    const id='ip:'+session.scope_id+':'+local_endpoint;
    if(nodes.has(id))continue;
    nodes.set(id,{
      id,kind:'host',label:local_endpoint,ip:local_endpoint,addresses:[local_endpoint],scope_id:session.scope_id,
      scope_label:session.scope_label,sources:[{kind:'arkime',label:'Saved Arkime observation',
        timestamp:session.first_packet,url:session.source_url}],services:[],mac_observations:[],
    });
    edges.push({id:'capture-membership:'+id,source:id,target:subnet,relation:'subnet_membership',label:'Reviewed capture placement'});
  }
  if(comparison?.status==='Observed translation'&&comparison.before.network&&comparison.after.network){
    const source='subnet:'+comparison.before.scope_id+':'+comparison.before.network;
    const target='subnet:'+comparison.after.scope_id+':'+comparison.after.network;
    if(nodes.has(source)&&nodes.has(target)){
      edges.push({id:'translation:'+comparison.before.receipt_id+':'+comparison.after.receipt_id,
        source,target,relation:'observed_translation',label:'Observed NAT path',confidence:'observed',
        interface_label:'Observed NAT path',traffic_url:comparison.traffic_url});
    }
  }
  return {nodes:[...nodes.values()],edges};
}
function applyCaptureMarkers(nodes,positions) {
  if(overlayMode!=='capture')return;
  for(const device of nodes){
    const feeds=device.capture_placements,owner=currentNodeElements.get(device.id),pos=positions.get(device.id);
    if(!feeds?.length||!owner||!pos)continue;
    const description=device.label+' · '+feeds.length+' reviewed capture feed'+(feeds.length===1?'':'s');
    // Keep the badge under the device icon or above the WAN Portal title.
    const [x,y]=pos.circular?[pos.w/2,69]:[23,52];
    const group=svgEl('g',{class:'capture-marker',transform:'translate('+x+' '+y+')',
      role:'button',tabindex:0,'aria-label':'Sensor coverage: '+description});
    const label=svgEl('text',{'text-anchor':'middle',y:4});label.textContent='S';
    const title=svgEl('title');title.textContent=description;
    group.append(title,svgEl('circle',{r:10}),label);
    group.onpointerdown=event=>event.stopPropagation();
    group.onclick=event=>{event.stopPropagation();showMapCaptureDevice(device,feeds);};
    group.onkeydown=event=>{
      if(event.key==='Enter'||event.key===' '){
        event.preventDefault();event.stopPropagation();showMapCaptureDevice(device,feeds);
      }
    };
    owner.append(group);
  }
}

function mapCaptureText(value) {
  if(Array.isArray(value))return value.map(mapCaptureText).join(' · ');
  return String(value||'Unknown').replaceAll('_',' ');
}
function mapCaptureLink(label,path) {
  return path?'<a href="'+esc(path)+'" target="_blank" rel="noopener">'+esc(label)+'</a>':'';
}
function mapCaptureDeviceSource(item) {
  return item.status==='Reviewed placement'&&item.device_run_id?
    '/api/device-configs/'+item.device_run_id+'/files/manifest.json':'';
}
function showMapCaptureDevice(device,feeds) {
  if(document.body.classList.contains('map-expanded'))setMapControlsVisibility(true);
  if(feeds.length===1)showMapCaptureDetail(feeds[0]);
  else{
    const heading=document.createElement('h3');
    heading.textContent=device.label+' capture feeds';
    $('mapCaptureDetail').replaceChildren(heading,...feeds.map(item=>mapCaptureFeedButton(item)));
  }
  const detail=$('mapCaptureDetail');
  detail.scrollIntoView({block:'nearest'});
  detail.querySelector('button, a')?.focus({preventScroll:true});
}
function mapCaptureFeedButton(item) {
  const button=document.createElement('button');button.type='button';button.className='secondary';
  button.dataset.feed=item.feed_id;button.setAttribute('aria-pressed','false');
  button.textContent=[item.sensor||item.capture_point,item.device_interface,item.session?.scope_label||item.status]
    .filter(Boolean).join(' · ');
  button.onclick=()=>showMapCaptureDetail(item);
  return button;
}
function showMapCaptureDetail(item) {
  if(!mapCaptureLayer.open)return;
  mapCaptureLayer.active=item.feed_id;
  for(const button of $('mapCaptureFeeds').children)button.setAttribute('aria-pressed',String(button.dataset.feed===item.feed_id));
  $('mapCaptureDetail').innerHTML='<h3>'+esc(item.sensor||item.capture_point)+'</h3><p>'+esc(item.status)
    +' · Revision '+item.revision+'</p><dl class="detail-grid">'+[
      ['Sensor location',item.location],['Capture point',item.capture_point],['Attachment',item.attachment],
      ['Capture device interface',item.device_interface||'No reviewed device interface'],
      ['Scope',item.session?.scope_label],['Capture method',item.method==='span'?'SPAN / mirror port':item.method],
      ['Configured visibility',item.visibility],['Direction',item.direction],['NAT side',item.nat_side],
      ['Filters and limits',item.limits],['Effective from',item.effective_from],
      ['Example observed at',item.session?.first_packet],
    ].map(([name,value])=>'<div><dt>'+esc(name)+'</dt><dd>'+esc(mapCaptureText(value))+'</dd></div>').join('')
    +'</dl><p>'+esc(item.reason||'')+' '+mapCaptureLink('Open original Arkime session',item.session?.source_url)
    +' '+mapCaptureLink('Open device collection record',mapCaptureDeviceSource(item))+'</p>';
}
async function mapCaptureApi(url,body) {
  const options=body instanceof FormData?{method:'POST',body}:body?{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)}:{cache:'no-store'};
  const response=await fetch(url,options),data=await response.json();
  if(!response.ok)throw new Error(Array.isArray(data.detail)?data.detail[0]?.msg||'Check the evidence fields.':data.detail||'Evidence could not be loaded.');
  return data;
}
function mapCaptureValueLink(text) {
  const url=new URL(text,location.origin);
  if(url.origin!==location.origin||url.pathname!=='/arkime'||!url.searchParams.get('sessions')||!url.searchParams.get('receipt')){
    throw new Error('Paste an Arkime link that opens one saved session in this NCT instance.');
  }
  return {import_id:url.searchParams.get('sessions'),receipt_id:url.searchParams.get('receipt')};
}
let sessionContextRead=0;
async function showSavedSessionContext(input) {
  const request=++sessionContextRead;
  const output=$('mapSessionContext'), value=input.value;
  output.hidden=!value;
  output.textContent='';
  if(!value)return;
  output.textContent='Checking the saved receipt…';
  try{
    const ref=mapCaptureValueLink(value);
    if(!/^arkime_[a-f0-9]{32}$/.test(ref.import_id)||!/^[a-f0-9]{64}$/.test(ref.receipt_id))throw new Error();
    const data=await mapCaptureApi('/api/arkime/imports/'+ref.import_id+'?limit=1&receipt='+ref.receipt_id);
    if(request!==sessionContextRead||input.value!==value)return;
    const session=data.sessions.find(r=>r.receipt_id===ref.receipt_id);
    if(!session||data.import_id!==ref.import_id)throw new Error();
    const original=document.createElement('a');
    original.href='/arkime?'+new URLSearchParams({sessions:ref.import_id,receipt:ref.receipt_id})+'#arkimeConnector';
    original.textContent='Open saved session';
    output.textContent='Recorded in '+data.scope.label+' · '+(data.operator_sensor||'Unknown observation point')+
      ' · '+mapCaptureSessionDescription(session)+' · Packets '+(session.first_packet||'unknown')+' – '+(session.last_packet||'unknown');
    output.append(' · ',original,document.createElement('br'),'Check the interface before recording a placement, or expand Compare retained sessions to check a second link.');
  }catch{
    if(request===sessionContextRead&&input.value===value)output.textContent='Saved session unavailable. Reopen the original receipt in Arkime before recording a placement.';
  }
}
function mapCaptureDeviceLink(text) {
  const url=new URL(text,location.origin),match=url.pathname.match(/^\/api\/device-configs\/([0-9a-f]{32})\/files\/([^/]+)$/);
  if(url.origin!==location.origin||!match)throw new Error('Paste a retained file link from Device Collection History.');
  return {run_id:match[1],filename:decodeURIComponent(match[2])};
}
function mapCaptureSessionDescription(session) {
  const endpoint=(address,port)=>port==null?address:(address.includes(':')?'['+address+']':address)+':'+port;
  return endpoint(session.source_ip,session.source_port)+' → '+endpoint(session.destination_ip,session.destination_port);
}
function mapCaptureComparisonDetails(result) {
  let firewallLabel=result.translation_format==='pfsense_state'?'Open original pfSense state file':'Open saved firewall evidence';
  if(result.translation_event_number)firewallLabel+=' · event '+result.translation_event_number;
  return '<h3>'+esc(result.status)+'</h3><p>'+esc(result.reason)+'</p><ul>'+[result.before,result.after].map(
    item=>'<li><strong>'+esc(item.scope_label)+'</strong> · '+esc(mapCaptureSessionDescription(item))+
      ' · '+esc(item.first_packet)+' · '+mapCaptureLink('Open original Arkime session',item.source_url)+'</li>').join('')+
    '</ul>'+mapCaptureLink(firewallLabel,result.translation_url)+' '+mapTrafficLink(result.traffic_url);
}
function clearMapCaptureComparison() {
  if(typeof mapCaptureLayer==='undefined'||!mapCaptureLayer.root)return;
  mapCaptureLayer.comparisonRequest++;
  mapCaptureLayer.comparison=null;
  $('mapCaptureComparison').replaceChildren();
  $('mapCaptureCompare').querySelector('[type=submit]').disabled=false;
}
function refreshMapCaptureNetworkChoices() {
  const networkControl=$('mapCapturePlacement').elements.saved_network_id;
  const previous=networkControl.value;
  const networks=(topology?.nodes||[]).filter(node=>node.saved_network_id&&node.scope_id);
  networkControl.replaceChildren(new Option('Unplaced on graph',''),...networks.map(
    node=>new Option((mapDisplayScopes.get(node.scope_id)||'Unresolved')+' · '+node.label,node.saved_network_id)));
  if(networks.some(node=>node.saved_network_id===previous))networkControl.value=previous;
}
async function refreshMapCaptureLayer({redraw=false}={}) {
  const sequence=++mapCaptureLayer.request;
  const scope=$('mapScopeFilter').value;
  mapCaptureLayer.scope=scope;
  const status=$('mapCaptureStatus');status.textContent='Reading saved capture placements…';
  const clearGraphics=redraw&&overlayMode==='capture'&&(mapCaptureLayer.placements.length>0||mapCaptureLayer.comparison);
  mapCaptureLayer.placements=[];
  clearMapCaptureComparison();
  $('mapCaptureFeeds').replaceChildren();
  $('mapCaptureDetail').replaceChildren();
  if(clearGraphics)renderMap();
  try{
    const url='/api/network-map/capture-placements'+(scope?'?'+new URLSearchParams({scope_id:scope}):'');
    const data=await mapCaptureApi(url);
    if(sequence!==mapCaptureLayer.request||!mapCaptureLayer.open||scope!==$('mapScopeFilter').value)return;
    if(!Array.isArray(data.placements))throw new Error('Capture placements unavailable. Refresh the map to try again.');
    mapCaptureLayer.placements=data.placements;
    const overlap=mapCaptureLayer.placements.some((a,i)=>a.status==='Reviewed placement'&&a.network&&
      mapCaptureLayer.placements.slice(i+1).some(b=>b.status==='Reviewed placement'&&a.scope_id===b.scope_id&&
        a.network===b.network&&a.attachment!==b.attachment));
    status.textContent=overlap?'Possible coverage overlap. Compare the original sessions before combining counts.':
      data.placements.length?'Select a feed to see its placement, visibility and saved example.':
      mapCaptureLayer.handoff?'No reviewed capture placements in this view.':
      'No reviewed capture placements. Open a saved Arkime session to record a SPAN, tap or other feed.';
    if(data.placements.length)status.textContent+=' Map markers require a verified device reference.';
    if(data.has_more)status.textContent+=' Showing 100 placements. Select a scope to narrow results.';
    $('mapCaptureFeeds').replaceChildren(...data.placements.map(mapCaptureFeedButton));
    const active=data.placements.find(item=>item.feed_id===mapCaptureLayer.active);
    if(active)showMapCaptureDetail(active);
    else $('mapCaptureDetail').replaceChildren();
    renderMap();
  }catch(error){if(sequence===mapCaptureLayer.request)status.textContent=error.message}
}
function syncMapCaptureLayer(){
  if(typeof mapCaptureLayer==='undefined'||!mapCaptureLayer.root)return;
  const anchor=document.body.classList.contains('map-expanded')?
    $('mapControlSidebar').querySelector('.map-control-group'):document.querySelector('.map-toolbar');
  if(anchor&&anchor.nextElementSibling!==mapCaptureLayer.root)anchor.after(mapCaptureLayer.root);
  const open=overlayMode==='capture'||mapCaptureLayer.handoff;
  if(open===mapCaptureLayer.open){
    if(open&&mapCaptureLayer.scope!==$('mapScopeFilter').value)refreshMapCaptureLayer();
    return;
  }
  mapCaptureLayer.open=open;
  mapCaptureLayer.root.hidden=!open;
  if(open)refreshMapCaptureLayer();
  else {mapCaptureLayer.request++;clearMapCaptureComparison();}
}
if(mapCaptureLayer.root){
  syncMapCaptureLayer();
  refreshMapCaptureNetworkChoices();
  const overlay=$('overlayMode');
  overlay.add(new Option('Overlay: Sensor coverage','capture'));
  $('refresh').addEventListener('click',()=>{
    if(mapCaptureLayer.open)refreshMapCaptureLayer({redraw:true});
  });
  $('mapCapturePlacement').onsubmit=async event=>{
    event.preventDefault();
    const form=event.currentTarget,button=form.querySelector('[type=submit]');button.disabled=true;
    try{
      const data=Object.fromEntries(new FormData(form));
      const reference=mapCaptureValueLink(data.session);delete data.session;
      data.expected_revision=Number(data.expected_revision);
      data.saved_network_id=data.saved_network_id||null;
      data.device_run_id=data.device_link?mapCaptureDeviceLink(data.device_link).run_id:null;
      data.device_interface=data.device_interface||null;
      delete data.device_link;
      await mapCaptureApi('/api/network-map/capture-placements',{...data,...reference});
      await refreshMapCaptureLayer({redraw:true});
    }catch(error){$('mapCaptureStatus').textContent=error.message}
    finally{button.disabled=false}
  };
  const compareForm=$('mapCaptureCompare');
  const firewallLink=compareForm.elements.translation, firewallLinkDrafts={runtime:'',config:''};
  let firewallKind=compareForm.elements.kind.value;
  $('mapSaveFirewallEvidence').onclick=async event=>{
    const button=event.currentTarget,status=$('mapFirewallUploadStatus');
    const fileInput=$('mapFirewallFile'),file=fileInput.files[0],address=$('mapFirewallAddress').value.trim();
    if(!address||!file){status.textContent='Enter the firewall device address and choose the original runtime file.';return;}
    const previousLink=firewallLink.value;
    const body=new FormData();
    for(const [key,value] of Object.entries({operator:'local-analyst',originating_host:location.hostname,
      device_type:'firewall',device_address:address,evidence_type:'firewall_runtime'}))body.append(key,value);
    body.append('result_file',file,file.name);
    button.disabled=true;status.textContent='Checking and saving the original firewall file…';
    try{
      const saved=await mapCaptureApi('/api/device-configs/upload',body);
      const link=saved.artifacts.find(artifact=>artifact.name===saved.retained_filename)?.url;
      if(!link)throw new Error('The file was saved. Open it in Device Collection History to copy its link.');
      if(firewallKind==='runtime'&&firewallLink.value===previousLink){
        firewallLink.value=link;
        firewallLink.dispatchEvent(new Event('input',{bubbles:true}));
      }else if(firewallKind==='config'&&firewallLinkDrafts.runtime===previousLink){
        firewallLinkDrafts.runtime=link;
      }
      if(fileInput.files[0]===file)fileInput.value='';
      status.textContent='Original firewall file saved. Compare evidence when both session links and placements are ready.';
    }catch(error){status.textContent=error.message}
    finally{button.disabled=false}
  };
  compareForm.addEventListener('input',()=>{
    const kind=compareForm.elements.kind.value;
    if(kind!==firewallKind){
      firewallLinkDrafts[firewallKind]=firewallLink.value;
      firewallLink.value=firewallLinkDrafts[kind];
      firewallKind=kind;
    }
    const configuration=kind==='config';
    const firewallSelected=configuration||Boolean(firewallLink.value.trim());
    $('mapFirewallUpload').hidden=configuration;
    $('mapCaptureBeforeLabel').textContent=firewallSelected?'Before translation session link':'First saved session link';
    $('mapCaptureAfterLabel').textContent=firewallSelected?'After translation session link':'Second saved session link';
    $('mapFirewallLinkLabel').textContent=configuration?'Retained firewall configuration link':'Optional retained firewall runtime link';
    firewallLink.required=configuration;
    const hadPath=Boolean(mapCaptureLayer.comparison);
    clearMapCaptureComparison();
    if(hadPath)renderMap();
  });
  compareForm.onsubmit=async event=>{
    event.preventDefault();
    const form=event.currentTarget,button=form.querySelector('[type=submit]'),output=$('mapCaptureComparison');
    clearMapCaptureComparison();
    const request=mapCaptureLayer.comparisonRequest,scope=$('mapScopeFilter').value;
    const current=()=>mapCaptureLayer.open&&request===mapCaptureLayer.comparisonRequest&&scope===$('mapScopeFilter').value;
    renderMap();
    button.disabled=true;output.textContent='Comparing saved evidence…';
    try{
      const data=Object.fromEntries(new FormData(form));
      const payload={before:mapCaptureValueLink(data.before),after:mapCaptureValueLink(data.after)};
      if(data.translation.trim()){
        payload.translation={...mapCaptureDeviceLink(data.translation),format:'auto'};
        payload.configured_only=data.kind==='config';
      }
      const result=await mapCaptureApi('/api/network-map/compare-captures',payload);
      if(!current())return;
      mapCaptureLayer.comparison=result;
      output.innerHTML=mapCaptureComparisonDetails(result);
      renderMap();
    }catch(error){if(current())output.textContent=error.message}
    finally{if(current())button.disabled=false}
  };
  const sourceInput=$('mapCapturePlacement').elements.session;
  sourceInput.oninput=()=>{++sessionContextRead;$('mapSessionContext').hidden=true;$('mapSessionContext').textContent=''};
  sourceInput.onchange=()=>showSavedSessionContext(sourceInput);
  const parameter=new URLSearchParams(location.search).get('captureSession');
  if(parameter){
    sourceInput.value=parameter;
    showSavedSessionContext(sourceInput);
    $('mapCaptureCompare').elements.before.value=parameter;
    mapCaptureLayer.handoff=true;
    syncMapCaptureLayer();
    // A receipt opens for review only. Keep both editing forms collapsed.
    const context=$('mapSessionContext');
    $('mapCaptureStatus').before(context);
    context.tabIndex=-1;
    context.focus({preventScroll:true});
  }
}
</script>
{COMMUNICATIONS}
</body></html>'''.replace('{COMMUNICATIONS}', COMMUNICATIONS + IP_QUICK).replace('{MANUAL_MAP}', MANUAL_MAP)
        .replace('{TECHNICAL_DIALOG}', TECHNICAL_DIALOG).replace('{TECHNICAL_SCRIPT}', VISIO_SCRIPT + OFFLINE_SCRIPT + TECHNICAL_SCRIPT)
        .replace('{VLAN_SCRIPT}', VLAN_SCRIPT)
        .replace('{LINE_DIALOG}', REVIEW_STYLE + LINE_DIALOG).replace('{LINE_SCRIPT}', REVIEW_SCRIPT + SCOPE_SCRIPT + LINE_SCRIPT)
        .replace('{EXPANSION_SCRIPT}', EXPANSION_SCRIPT)
        .replace('{PRESET_DIALOG}', PRESET_DIALOG).replace('{PRESET_SCRIPT}', PRESET_SCRIPT)
    )
