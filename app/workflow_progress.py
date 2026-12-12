"""Shared status markers. Safe to embed in the standalone, offline console."""

PROGRESS_CSS = r"""
.flow-mark{display:inline-flex;align-items:baseline;gap:.55em;font-weight:650;line-height:1.45}
.flow-mark::before{display:inline-block;flex:none;width:1.15em;text-align:center;content:"○"}
.flow-done::before{content:"✓"}
.flow-active,.flow-input,.flow-done::before{color:var(--blue,var(--accent))}
.flow-active::before{content:"";width:.85em;height:.85em;border:.14em solid currentColor;
  border-right-color:transparent;border-radius:50%;animation:flow-spin 1.2s linear infinite}
.flow-input::before{content:"➜"}
.flow-wait::before{content:"Ⅱ"}
.flow-issue::before{content:"!";border:1px solid;border-radius:50%;line-height:1.15}
.flow-issue{color:var(--text);text-decoration:underline dotted;text-underline-offset:.24em}
.flow-target{outline:2px solid var(--blue,var(--accent));outline-offset:4px;scroll-margin:6rem}
.flow-target:focus-visible{outline:4px double var(--blue,var(--accent));outline-offset:5px}
@keyframes flow-spin{to{transform:rotate(1turn)}}
@media(prefers-reduced-motion:reduce){.flow-active::before{animation:none}}
"""
