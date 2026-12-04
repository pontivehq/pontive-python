from __future__ import annotations

from typing import Any

import httpx
import pytest

from pontive import AsyncPlatform, ConfigurationError, Platform
from pontive.management import APIError


class Recorder:
    def __init__(self, status: int = 200, body: Any = None) -> None:
        self.status, self.body = status, body if body is not None else {}
        self.calls: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        request.read()
        self.calls.append(request)
        return httpx.Response(self.status, json=self.body)


def test_a_workspace_key_goes_to_api_pontive_com() -> None:
    rec = Recorder(body={"id": "proj_1"})
    platform = Platform(
        workspace_key="pontive_wsk_abc", env={}, http_client=httpx.Client(transport=httpx.MockTransport(rec))
    )
    platform.projects.get("proj_1")
    assert str(rec.calls[0].url) == "https://api.pontive.com/v1/projects/proj_1"
    assert rec.calls[0].headers["authorization"] == "Bearer pontive_wsk_abc"


def test_a_personal_access_token_and_another_installation_from_the_environment() -> None:
    rec = Recorder(
        body={"object": "list", "data": [], "pagination": {"page": 1, "limit": 25, "total": 0, "total_pages": 0}}
    )
    platform = Platform(
        env={"PONTIVE_ACCESS_TOKEN": "pontive_pat_xyz", "PONTIVE_PLATFORM_URL": "https://api.pontive-dev.com/v1"},
        http_client=httpx.Client(transport=httpx.MockTransport(rec)),
    )
    list(platform.instances.list(project_id="proj_1"))
    assert rec.calls[0].url.host == "api.pontive-dev.com"
    assert rec.calls[0].url.path == "/v1/instances"
    assert rec.calls[0].url.params["project_id"] == "proj_1"
    assert rec.calls[0].headers["authorization"] == "Bearer pontive_pat_xyz"


def test_an_instance_secret_key_and_a_refusal() -> None:
    rec = Recorder(status=201, body={"object": "secret_key", "id": "key_1", "value": "pontive_sk_sandbox_us_x"})
    platform = Platform(
        workspace_key="pontive_wsk_abc", env={}, http_client=httpx.Client(transport=httpx.MockTransport(rec))
    )
    key = platform.instances.create_secret_key("inst_1", {"name": "ci", "role": "developer"})
    assert key["value"] == "pontive_sk_sandbox_us_x"
    assert rec.calls[0].url.path == "/v1/instances/inst_1/secret-keys"

    refused = Recorder(status=403, body={"error": {"type": "forbidden", "code": "credential_refused", "message": "no"}})
    platform = Platform(
        workspace_key="pontive_wsk_abc",
        env={},
        max_retries=0,
        http_client=httpx.Client(transport=httpx.MockTransport(refused)),
    )
    with pytest.raises(APIError) as err:
        platform.workspaces.get("ws_1")
    assert err.value.status == 403


def test_needs_a_credential_and_leaves_session_routes_out() -> None:
    with pytest.raises(ConfigurationError):
        Platform(env={})
    platform = Platform(workspace_key="pontive_wsk_abc", env={})
    assert not hasattr(platform.workspaces, "create")
    assert not hasattr(platform.workspaces, "delete")
    assert not hasattr(platform, "personal_access_tokens")


async def test_async() -> None:
    rec = Recorder(body={"id": "ws_1"})
    platform = AsyncPlatform(
        workspace_key="pontive_wsk_abc", env={}, http_client=httpx.AsyncClient(transport=httpx.MockTransport(rec))
    )
    await platform.workspaces.get("ws_1")
    assert rec.calls[0].url.path == "/v1/workspaces/ws_1"
