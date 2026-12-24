"""Present, approve and refuse pending Keeper requests for the operator.

The page lists what is waiting; the operator approves one with a code from
his keeper authenticator entry, or refuses it with one tap. The keeper is
reached as a ``review_users`` account: by its Unix socket on the keeper host
(``SCITEX_SECURITY_KEEPER_REVIEW_SOCKET``), or from another host through the
``secret relay-review`` forced command (``SCITEX_SECURITY_KEEPER_REVIEW_RELAY``,
an argv such as ``["ssh", "-T", "scitex-keeper-review"]``). No code from a
mail is needed; the keeper checks the authenticator code and logs the
operator label, never the code.
"""

from pathlib import Path

try:
    from django import forms
    from django.conf import settings
    from django.http import HttpRequest, HttpResponse, JsonResponse
    from django.middleware.csrf import get_token
    from django.shortcuts import render
    from django.views.decorators.cache import never_cache
    from django.views.decorators.csrf import csrf_protect
    from django.views.decorators.debug import sensitive_post_parameters
    from django.views.decorators.http import require_http_methods
except ImportError as exc:
    raise ImportError(
        "Keeper Web support needs Django. Install scitex-security[all]."
    ) from exc

from scitex_security.secret._common import SecretError
from scitex_security.secret._grant_client import call, call_relay

_GRANT_ID = r"^g-[0-9]{14}-[a-f0-9]{8}$"


class ApprovalForm(forms.Form):
    grant_id = forms.RegexField(_GRANT_ID, max_length=25, widget=forms.HiddenInput)
    totp = forms.RegexField(
        r"^[0-9]{6}$",
        max_length=6,
        label="Code from your authenticator (SciTeX keeper)",
        widget=forms.TextInput(
            attrs={
                "inputmode": "numeric",
                "autocomplete": "one-time-code",
                "pattern": "[0-9]{6}",
            }
        ),
    )


class RefusalForm(forms.Form):
    grant_id = forms.RegexField(_GRANT_ID, max_length=25, widget=forms.HiddenInput)


class _Unavailable(Exception):
    pass


def _review_error(message: str, status: int, as_json: bool) -> HttpResponse:
    if as_json:
        return JsonResponse({"error": message}, status=status)
    return HttpResponse(message, status=status)


def _keeper():
    """A function sending one review request to the configured keeper."""
    relay = getattr(settings, "SCITEX_SECURITY_KEEPER_REVIEW_RELAY", None)
    socket_value = getattr(settings, "SCITEX_SECURITY_KEEPER_REVIEW_SOCKET", None)
    if relay and socket_value:
        raise _Unavailable("configure either the review socket or the relay")
    if relay:
        if isinstance(relay, str) or not all(isinstance(a, str) for a in relay):
            raise _Unavailable("the review relay must be an argv list")
        argv = list(relay)
        return lambda payload: call_relay(argv, payload, timeout=20, attempts=1)
    if socket_value and Path(socket_value).is_absolute():
        path = Path(socket_value)
        return lambda payload: call(path, payload, timeout=5)
    raise _Unavailable("no review socket or relay")


@sensitive_post_parameters("totp")
@never_cache
@csrf_protect
@require_http_methods(["GET", "POST"])
def review_view(request: HttpRequest, *, as_json: bool = False) -> HttpResponse:
    """Show the Keeper queue; pass an approval or a refusal to the Keeper."""
    if not request.user.is_active or not request.user.is_superuser:
        return _review_error("Operator access required.", 403, as_json)
    try:
        send = _keeper()
    except _Unavailable:
        return _review_error("Browser approval is unavailable.", 503, as_json)
    operator = f"operator-{request.user.pk}"

    try:
        if request.method == "POST":
            refuse = request.POST.get("decision") == "refuse"
            form = (RefusalForm if refuse else ApprovalForm)(request.POST)
            if not form.is_valid():
                return _review_error(
                    "The approval form is incomplete or invalid.", 400, as_json
                )
            op = "review.deny" if refuse else "review.approve"
            result = send({"op": op, "agent": operator, **form.cleaned_data})
            if as_json:
                return JsonResponse(
                    {
                        "id": result["grant_id"],
                        "state": result["state"],
                        "reason": result.get("reason", ""),
                    }
                )
            return render(
                request,
                "scitex_security/keeper_review.html",
                {"decision": result["state"], "reason": result.get("reason", "")},
            )
        result = send({"op": "review.pending", "agent": operator})
    except SecretError as exc:
        message = "Keeper could not process the request."
        if as_json:
            return JsonResponse({"error": message, "detail": exc.message}, status=503)
        return HttpResponse(
            f"{message} {exc.message}",
            status=503,
            content_type="text/plain; charset=utf-8",
        )
    except OSError:
        return _review_error("Keeper could not process the request.", 503, as_json)

    if as_json:
        get_token(request)
        return JsonResponse({"grants": result["grants"]})

    requests = [
        {
            "grant": grant,
            "form": ApprovalForm(initial={"grant_id": grant["id"]}),
            "refuse": RefusalForm(initial={"grant_id": grant["id"]}),
        }
        for grant in result["grants"]
    ]
    return render(request, "scitex_security/keeper_review.html", {"requests": requests})
