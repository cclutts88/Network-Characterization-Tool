"""Verify the browser writer with independent ZIP and XML readers."""
from pathlib import Path
import shutil
import subprocess
from xml.etree import ElementTree as ET
from zipfile import ZipFile

import pytest


def test_native_visio_package_and_glue(tmp_path):
    node = shutil.which("node")
    if not node:
        pytest.skip("Node.js is required for the browser Visio writer")
    source = (Path(__file__).parents[1] / "app/map_visio_ui.py").read_text(encoding="utf-8")
    script = source.split("r'''", 1)[1].rsplit("'''", 1)[0]
    fixture = tmp_path / "fixture.cjs"
    fixture.write_text(script + r"""
const fs=require('node:fs');
const base={x:100,y:164,w:196,h:128,wLabel:196,size:13,kind:'router',
  lines:['R&D <East> "산" 🖧','</Text><Cell F="injected"/>','\u0001\ud800'],source:'private-evidence'};
const nodes=[base,{...base,x:440,kind:'firewall',lines:['Firewall']}];
const link={from:0,to:1,points:[[100,132],[440,132]],color:'#425e75',weight:2,pattern:1,
  caption:{text:'Gi0/1 & VLAN 20',at:[275,132]}};
const diagram={width:1200,height:540,nodes,links:[link],heading:'Test',subtitle:'Lab',legend:'Key'};
(async()=>{
  fs.writeFileSync('link.vsdx',Buffer.from(await visioDrawing(diagram).arrayBuffer()));
  fs.writeFileSync('single.vsdx',Buffer.from(await visioDrawing({...diagram,nodes:[base],links:[]}).arrayBuffer()));
  require('node:assert/strict').throws(()=>visioDrawing({...diagram,width:NaN}));
})().catch(e=>{console.error(e);process.exitCode=1});
""", encoding="utf-8")
    subprocess.run([node, str(fixture)], cwd=tmp_path, check=True, timeout=30)
    ns = "{http://schemas.microsoft.com/office/visio/2012/main}"
    for filename, expected in (("link.vsdx", 2), ("single.vsdx", 0)):
        with ZipFile(tmp_path / filename) as archive:
            assert archive.testzip() is None
            assert sorted(archive.namelist()) == sorted([
                "[Content_Types].xml", "_rels/.rels", "visio/document.xml",
                "visio/_rels/document.xml.rels", "visio/pages/pages.xml",
                "visio/pages/_rels/pages.xml.rels", "visio/pages/page1.xml",
            ])
            parts = {}
            for name in archive.namelist():
                data = archive.read(name)
                assert b"private-evidence" not in data and b"TargetMode" not in data
                parts[name] = ET.fromstring(data)
            page = parts["visio/pages/page1.xml"]
            shapes = page.findall(f"{ns}Shapes/{ns}Shape")
            by_id = {shape.attrib["ID"]: shape for shape in shapes}
            assert len(by_id) == len(shapes)
            assert 'R&D <East> "산" 🖧' in "".join(page.itertext())
            assert not any(cell.get("F") == "injected" for cell in page.iter(ns+"Cell"))
            refs = page.findall(f"{ns}Connects/{ns}Connect")
            assert len(refs) == expected
            if refs:
                assert {ref.get("FromCell") for ref in refs} == {"BeginX", "EndX"}
                assert len({ref.get("ToSheet") for ref in refs}) == 2
                assert "Gi0/1 & VLAN 20" in "".join(page.itertext())
            for ref in refs:
                wire, target = by_id[ref.get("FromSheet")], by_id[ref.get("ToSheet")]
                pin = wire.find(f"{ns}Cell[@N='{ref.get('FromCell')}']")
                assert "Sheet." + ref.get("ToSheet") + "!Connections.X1" in pin.get("F")
                assert target.find(f"{ns}Section[@N='Connection']/{ns}Row[@IX='0']") is not None
