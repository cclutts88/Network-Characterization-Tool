from html import escape

from fastapi.responses import HTMLResponse


def _source_link(url: str | None, label: str, prefix: str) -> str:
    if not url or not url.startswith(prefix):
        return ""
    return f'<a href="{escape(url)}" target="_blank" rel="noopener">{escape(label)}</a>'


def _observation(item: dict, title: str) -> str:
    def endpoint(side: str) -> str:
        address, port = item[f"{side}_ip"], item[f"{side}_port"]
        if port is None:
            return address
        return f"[{address}]:{port}" if ":" in address else f"{address}:{port}"

    method = {"span": "SPAN / mirror port", "tap": "Network tap", "other": "Other"}
    fields = (
        ("Observation window (UTC)", f"{item['first_packet']} to {item['last_packet']}"),
        ("Capture point", item.get("capture_point")),
        ("Device interface", item.get("device_interface")),
        ("Capture method", method.get(item.get("method"))),
        ("Observed flow", f"{item['transport'].upper()} · {endpoint('source')} → {endpoint('destination')}"),
        ("Packets", item.get("packet_count")),
        ("Bytes", item.get("byte_count")),
    )
    rows = "".join(
        f"<dt>{escape(label)}</dt><dd>{escape(format(value, ',') if isinstance(value, int) else value or 'Unknown')}</dd>"
        for label, value in fields
    )
    link = _source_link(item["source_url"], "Open original Arkime session", "/arkime?")
    return (
        f'<section class="panel"><h2>{escape(title)}</h2>'
        f'<p class="meta">Network Scope · {escape(item["scope_label"])}</p><dl>{rows}</dl>'
        f"<p>{link}</p></section>"
    )


def connection_traffic_page(result: dict | None, *, status_code: int = 200) -> HTMLResponse:
    if result is None:
        content = (
            '<section class="panel" role="status"><h2>Connection evidence unavailable</h2>'
            '<p>The selected evidence may have changed, been retired, or lost its verified placement. '
            'Return to the original Map tab and reopen traffic details from the current connection.</p>'
            '<p><a href="/network-map#mapWorkspace">Open Map</a></p></section>'
        )
    else:
        status = result["status"]
        captions = {
            "Observed translation": ("Inside capture", "Translated capture"),
            "Possible duplicate traffic": ("Capture A", "Capture B"),
            "Reviewed capture placement": ("Saved example",),
        }[status]
        context = f"<p>{escape(result['connection'])}</p>" if "connection" in result else ""
        warning = (
            "These counts describe one retained observation at its capture point."
            if len(captions) == 1
            else "The captures remain separate. A combined total is unavailable for this pair."
        )
        rows = "".join(_observation(item, title) for item, title in zip(result["observations"], captions))
        firewall_label = "Open original firewall evidence"
        if result.get("translation_event_number"):
            firewall_label += f" · event {result['translation_event_number']}"
        firewall = _source_link(result.get("translation_url"), firewall_label, "/api/device-configs/")
        device = _source_link(result.get("device_url"), "Open device collection record", "/api/device-configs/")
        supporting = f'<section class="panel"><h2>Supporting evidence</h2><p>{firewall or device}</p></section>' if firewall or device else ""
        content = (
            f'<section class="panel"><h2>{escape(status)}</h2>{context}'
            f'<p>{escape(result["reason"])}</p><p class="meta">{escape(warning)}</p></section>'
            f'<div class="traffic-observations">{rows}</div>{supporting}'
        )
    return HTMLResponse(
        '''<!doctype html>
<html lang="en" class="nct-shell-loading">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>NCT · Connection Traffic</title>
<style id="nct-shell-bootstrap">html.nct-shell-loading body{visibility:hidden}</style>
<style>
  *{box-sizing:border-box}
  body{margin:0;background:var(--nct-background,Canvas);color:var(--nct-text,CanvasText);font:15px/1.5 system-ui}
  main{max-width:1100px;margin:auto;padding:clamp(16px,4vw,36px)}
  h1,h2{line-height:1.2;margin:0 0 10px}
  h2{font-size:1.15rem}
  p{margin:8px 0;overflow-wrap:anywhere}
  a{color:var(--nct-accent,LinkText)}
  a:focus-visible{outline:2px solid currentColor;outline-offset:3px}
  .panel{padding:clamp(14px,3vw,22px);margin:14px 0;border:1px solid var(--nct-line,GrayText);
         border-radius:10px;background:var(--nct-panel,Canvas)}
  .meta{color:var(--nct-muted,CanvasText)}
  .traffic-observations{display:grid;gap:16px;grid-template-columns:repeat(auto-fit,minmax(min(100%, 330px),1fr))}
  .traffic-observations .panel{margin:0}
  dl{display:grid;grid-template-columns:auto minmax(0,1fr);gap:8px 18px;margin:12px 0 16px}
  dt{font-weight:600}
  dd{margin:0;overflow-wrap:anywhere}
  @media (max-width:440px){dl{display:block}dd{margin-bottom:10px}}
</style>
<script src="/assets/nct-session.js"></script></head>
<body><header><strong>NCT</strong> · Network Characterization Tool</header>
<main id="connectionTraffic"><h1>Connection Traffic</h1>'''
        + content + "</main></body></html>",
        status_code=status_code,
        headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
    )
