"""Pipe a synthetic authenticated app to an isolated browser. No listening socket."""
import json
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
        mp.setattr("app.scoped_hostname_inventory.page_scoped_hostnames",lambda *a,**k:dict(items=[],has_more=False))
        clients={"lead":fixture.admin}
        try:
            for line in sys.stdin:
                req=json.loads(line)
                user=req["user"]
                if user not in clients:
                    clients[user]=fixture.client(user)
                response=clients[user].request(req["method"],req["path"],content=req["data"],
                    headers={"Content-Type":"application/json"},follow_redirects=False)
                print(json.dumps(dict(status=response.status_code,contentType=response.headers["content-type"],
                                      body=response.text)),flush=True)
        finally:
            setup.close()
            assert contact.call_count == 0


if __name__=="__main__":
    run()
