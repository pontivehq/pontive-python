from __future__ import annotations

from django.conf import settings
from django.http import HttpRequest, JsonResponse
from django.urls import path

from pontive.django import get_session, login_required, require_bearer, well_known_urls

rs = settings.RS


@login_required
def me(request: HttpRequest) -> JsonResponse:
    session = get_session(request)
    assert session is not None
    return JsonResponse({"user": session.user.id, "gen": session.claims.get("gen")})


@login_required
async def ame(request: HttpRequest) -> JsonResponse:
    session = get_session(request)
    assert session is not None
    return JsonResponse({"user": session.user.id})


@require_bearer(rs, scopes=["files:read"])
def files(request: HttpRequest) -> JsonResponse:
    return JsonResponse({"sub": request.principal.sub})  # type: ignore[attr-defined]


@require_bearer(rs, scopes=["files:read"])
async def afiles(request: HttpRequest) -> JsonResponse:
    return JsonResponse({"sub": request.principal.sub, "method": request.method})  # type: ignore[attr-defined]


urlpatterns = [
    *well_known_urls(rs),
    path("me", me),
    path("ame", ame),
    path("files", files),
    path("afiles", afiles),
]
