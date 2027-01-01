"""Pipe a synthetic authenticated app to an isolated browser. No listening socket."""
import json
import os
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import pytest
from app import device_configs as dc
from test_individual_access import lab


def run():
    with (TemporaryDirectory() as temp, pytest.MonkeyPatch.context() as mp,
        patch.object(dc, "start_interactive_session",return_value={"status":"held"}) as contact
    ):
        setup = lab.__wrapped__(mp, Path(temp))
        fixture = next(setup)
        if os.environ.get("NCT_RETENTION_ONLY"):
            from test_assigned_reads import retained
            with patch("app.arkime_evidence.utc_now", return_value="2020-01-01T00:00:00Z"):
                for index in range(11):
                    retained(fixture, fixture.scope if index % 2 else fixture.other, "shared")
        elif os.environ.get("NCT_READS_ONLY"):
            from test_assigned_reads import allow, populate, retained
            populate(fixture)
            retained(fixture, fixture.scope, "second")
            allow(fixture, "inventory", "names", "export", "arkime", "originals")
            allow(fixture, "inventory", "names", "arkime", scope=fixture.other)
        else:
            mp.setattr("app.scoped_hostname_inventory.page_scoped_hostnames",lambda *a,**k:dict(items=[],has_more=False))
        from app import poc
        from test_scoped_nmap import authorize, network
        mp.setenv("NCT_ACTIVE_COLLECTION_MODE", "enabled")
        mp.setattr(poc, "available_interfaces", lambda: {"test0"})
        mp.setattr(poc, "dispatch_next_queued_run", lambda **kwargs: None)
        poc.init_poc_storage(fixture.path)
        authorize(fixture.path, fixture.scope)
        network(fixture.path, fixture.scope, "Local", "192.0.2.0/28")
        network(fixture.path, fixture.other, "Hidden", "198.51.100.0/28")
        from app.database import connect_database
        clients={"lead":fixture.admin}
        try:
            for line in sys.stdin:
                req=json.loads(line)
                user=req["user"]
                if user not in clients:
                    clients[user]=fixture.client(user)
                response=clients[user].request(req["method"],req["path"],content=req["data"],
                    headers={"Content-Type":"application/json"},follow_redirects=False)
                if req["path"].startswith("/api/access/nmap?") and response.json().get("recent"):
                    with connect_database(fixture.path) as db:
                        db.execute("""UPDATE scan_runs SET status='completed',
                            manifest_json=json_set(manifest_json,'$.partial_results',1,'$.status','completed')""")
                print(json.dumps(dict(status=response.status_code,contentType=response.headers["content-type"],
                                      headers={k: v for k, v in response.headers.items() if k == "content-disposition"},
                                      body=response.text)),flush=True)
        finally:
            setup.close()
            assert contact.call_count == 0


if __name__=="__main__":
    run()
