from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

import pontive.platform as platform_errors
from pontive import AsyncPlatform, ConfigurationError, Platform
from pontive.management import APIError, ConflictError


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


def test_a_decision_key_for_a_resource_servers_from_token() -> None:
    rec = Recorder(
        status=201,
        body={"object": "secret_key", "id": "key_2", "role": "decision", "value": "pontive_sk_sandbox_us_y"},
    )
    platform = Platform(
        workspace_key="pontive_wsk_abc", env={}, http_client=httpx.Client(transport=httpx.MockTransport(rec))
    )
    key = platform.instances.create_secret_key("ins_1", {"name": "api-server", "role": "decision"})
    assert key["role"] == "decision"
    assert json.loads(rec.calls[0].content) == {"name": "api-server", "role": "decision"}


def test_an_instance_secret_key_and_a_refusal() -> None:
    rec = Recorder(status=201, body={"object": "secret_key", "id": "key_1", "value": "pontive_sk_sandbox_us_x"})
    platform = Platform(
        workspace_key="pontive_wsk_abc", env={}, http_client=httpx.Client(transport=httpx.MockTransport(rec))
    )
    key = platform.instances.create_secret_key("ins_1", {"name": "ci", "role": "developer"})
    assert key["value"] == "pontive_sk_sandbox_us_x"
    assert rec.calls[0].url.path == "/v1/instances/ins_1/secret-keys"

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


PREVIEW = {
    "object": "project_upgrade_preview",
    "project_id": "proj_1",
    "plan": "pro",
    "irreversible": True,
    "charges": {
        "currency": "USD",
        "b2b_project": "90.00",
        "b2b_project_prorated": "45.00",
        "b2b_project_prorated_until": "2027-01-01T00:00:00Z",
        "b2b_project_recurring": "90.00",
    },
    "token": "1765790400.abc",
    "expires_at": "2026-12-15T09:45:00Z",
}


def test_a_project_upgrade_takes_the_preview_token_back() -> None:
    def answer(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/upgrade/preview"):
            return httpx.Response(200, json=PREVIEW)
        return httpx.Response(200, json={"object": "project", "id": "proj_1", "tenancy_mode": "b2b"})

    rec = Recorder()
    platform = Platform(
        workspace_key="pontive_wsk_abc",
        env={},
        http_client=httpx.Client(transport=httpx.MockTransport(lambda r: (rec(r), answer(r))[1])),
    )
    preview = platform.projects.preview_upgrade("proj_1")
    charges = preview["charges"]
    assert charges is not None
    assert charges["b2b_project_prorated"] == "45.00"
    assert charges["b2b_project_recurring"] == "90.00"
    project = platform.projects.upgrade("proj_1", {"token": preview["token"]})
    assert project["tenancy_mode"] == "b2b"
    assert rec.calls[0].method == "POST" and rec.calls[0].url.path == "/v1/projects/proj_1/upgrade/preview"
    assert rec.calls[1].method == "POST" and rec.calls[1].url.path == "/v1/projects/proj_1/upgrade"
    assert rec.calls[1].content == b'{"token":"1765790400.abc"}'


@pytest.mark.parametrize(
    ("code", "kind"),
    [
        ("preview_stale", platform_errors.PreviewStaleError),
        ("organization_limit_exceeded", platform_errors.OrganizationLimitExceededError),
        ("tenancy_mode_b2b", platform_errors.TenancyModeB2BError),
        ("seat_limit_reached", ConflictError),
    ],
)
def test_the_upgrade_refusals_are_typed(code: str, kind: type[APIError]) -> None:
    refused = Recorder(status=409, body={"error": {"type": "conflict_error", "code": code, "message": "no"}})
    platform = Platform(
        workspace_key="pontive_wsk_abc",
        env={},
        max_retries=0,
        http_client=httpx.Client(transport=httpx.MockTransport(refused)),
    )
    with pytest.raises(ConflictError) as err:
        platform.projects.upgrade("proj_1", {"token": "1765790400.abc"})
    assert type(err.value) is kind
    assert err.value.code == code


async def test_async_upgrade_refusal_is_typed() -> None:
    refused = Recorder(status=409, body={"error": {"code": "preview_stale", "message": "read the preview again"}})
    platform = AsyncPlatform(
        workspace_key="pontive_wsk_abc",
        env={},
        max_retries=0,
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(refused)),
    )
    with pytest.raises(platform_errors.PreviewStaleError):
        await platform.projects.upgrade("proj_1", {"token": "t"})
