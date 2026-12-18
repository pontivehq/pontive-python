"""
An API that accepts Pontive access tokens, with FastAPI.

    pip install "pontive[fastapi]" uvicorn
    export PONTIVE_ISSUER=https://<your auth domain>
    export API_RESOURCE=https://api.example.com   # the API's identifier, as registered in Pontive
    uvicorn examples.fastapi_api:app --reload

Then call it with a token issued for the API:

    curl -H "Authorization: Bearer $TOKEN" http://localhost:8000/files
    curl http://localhost:8000/.well-known/oauth-protected-resource
"""

from __future__ import annotations

import os
from typing import Annotated, Any

from fastapi import Depends, FastAPI

from pontive import Principal, ResourceServer
from pontive.fastapi import add_resource_server, require_bearer

rs = ResourceServer(
    issuer=os.environ["PONTIVE_ISSUER"],
    resource=os.environ.get("API_RESOURCE", "https://api.example.com"),
    scopes=["files:read", "files:write"],
)

app = FastAPI(title="Files API")
add_resource_server(app, rs)


@app.get("/files")
async def list_files(
    principal: Annotated[Principal, Depends(require_bearer(rs, scopes=["files:read"]))],
) -> dict[str, Any]:
    # Tenant data keys on org_id, never sub. A delegated token (an agent acting
    # for the user) has is_delegated set: check it by token, never by sub alone.
    return {
        "caller": principal.sub,
        "organization": principal.org_id,
        "delegated": principal.is_delegated,
        "agent": principal.actor.sub if principal.actor else None,
        "files": [],
    }


@app.post("/files")
async def create_file(
    principal: Annotated[Principal, Depends(require_bearer(rs, scopes=["files:write"], permissions=["file:create"]))],
) -> dict[str, Any]:
    return {"created_by": principal.sub}
