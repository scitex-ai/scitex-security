"""Serve a read-only Keeper projection to an authenticated operator."""

import json
from pathlib import Path

try:
    from django.conf import settings
    from django.http import HttpRequest, HttpResponse, JsonResponse
    from django.shortcuts import render
    from django.views.decorators.cache import never_cache
    from django.views.decorators.http import require_GET
except ImportError as exc:
    raise ImportError(
        "Keeper Web support needs Django. Install scitex-security[all]."
    ) from exc

from scitex_security.secret._grant_ops import HISTORY_FIELDS

_MAX_SNAPSHOT_BYTES = 256 * 1024


def _history_snapshot() -> dict:
    path = Path(settings.SCITEX_SECURITY_KEEPER_HISTORY_FILE)
    with path.open("rb") as stream:
        raw = stream.read(_MAX_SNAPSHOT_BYTES + 1)
    if len(raw) > _MAX_SNAPSHOT_BYTES:
        raise ValueError("Keeper history is too large")
    snapshot = json.loads(raw)
    if not isinstance(snapshot, dict):
        raise ValueError("Keeper history has an invalid shape")
    total, events = snapshot.get("total"), snapshot.get("events")
    if (
        type(total) is not int
        or not isinstance(events, list)
        or not len(events) <= total
        or len(events) > 100
    ):
        raise ValueError("Keeper history has an invalid event count")
    for event in events:
        if (
            not isinstance(event, dict)
            or not {"ts", "event"} <= event.keys()
            or event.keys() - HISTORY_FIELDS
        ):
            raise ValueError("Keeper history has an invalid event")
    return {"total": total, "events": events}


@never_cache
def history_api(request: HttpRequest, snapshot_id: str) -> JsonResponse:
    if request.method != "GET":
        response = _api_error(
            405, "scitex-security.method_not_allowed", "Use GET to read Keeper history."
        )
        response["Allow"] = "GET"
        return response
    if not request.user.is_active or not request.user.is_superuser:
        return _api_error(
            403, "scitex-security.operator_required", "Operator access required."
        )
    if snapshot_id != "latest":
        return _api_error(
            404, "scitex-security.snapshot_not_found", "Keeper snapshot not found."
        )
    try:
        snapshot = _history_snapshot()
    except (AttributeError, TypeError, ValueError, OSError):
        return _api_error(
            503, "scitex-security.history_unavailable", "Keeper history is unavailable."
        )
    return JsonResponse(snapshot)


def _api_error(status: int, code: str, message: str) -> JsonResponse:
    return JsonResponse({"error": {"code": code, "message": message}}, status=status)


@never_cache
@require_GET
def history_view(request: HttpRequest) -> HttpResponse:
    if not request.user.is_active or not request.user.is_superuser:
        return HttpResponse("Operator access required.", status=403)
    try:
        snapshot = _history_snapshot()
    except (AttributeError, TypeError, ValueError, OSError):
        return HttpResponse("Keeper history is unavailable.", status=503)
    review_enabled = bool(
        getattr(settings, "SCITEX_SECURITY_KEEPER_REVIEW_SOCKET", None)
    )
    return render(
        request,
        "scitex_security/keeper_history.html",
        {**snapshot, "review_enabled": review_enabled},
    )
