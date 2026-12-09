"""Present and approve pending Keeper requests with a restricted Unix account."""

from pathlib import Path

try:
    from django import forms
    from django.conf import settings
    from django.http import HttpRequest, HttpResponse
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
from scitex_security.secret._grant_client import call


class ApprovalForm(forms.Form):
    grant_id = forms.RegexField(
        r"^g-[0-9]{14}-[a-f0-9]{8}$", max_length=25, widget=forms.HiddenInput
    )
    request_code = forms.RegexField(
        r"^[A-Za-z0-9]{4}-?[A-Za-z0-9]{4}$",
        max_length=9,
        label="Code from the request email",
        widget=forms.PasswordInput,
    )
    totp = forms.RegexField(
        r"^[0-9]{6}$",
        max_length=6,
        label="Authenticator code",
        widget=forms.PasswordInput(
            attrs={"inputmode": "numeric", "autocomplete": "one-time-code"}
        ),
    )


@sensitive_post_parameters("request_code", "totp")
@never_cache
@csrf_protect
@require_http_methods(["GET", "POST"])
def review_view(request: HttpRequest) -> HttpResponse:
    """Show the Keeper queue and send operator proof over the review socket."""
    if not request.user.is_active or not request.user.is_superuser:
        return HttpResponse("Operator access required.", status=403)
    socket_value = getattr(settings, "SCITEX_SECURITY_KEEPER_REVIEW_SOCKET", None)
    if not socket_value:
        return HttpResponse("Browser approval is unavailable.", status=503)
    socket_path = Path(socket_value)
    if not socket_path.is_absolute():
        return HttpResponse("Browser approval is unavailable.", status=503)
    operator = f"operator-{request.user.pk}"

    try:
        if request.method == "POST":
            form = ApprovalForm(request.POST)
            if not form.is_valid():
                return HttpResponse(
                    "The approval form is incomplete or invalid.", status=400
                )
            result = call(
                socket_path,
                {"op": "review.approve", "agent": operator, **form.cleaned_data},
                timeout=5,
            )
            return render(
                request,
                "scitex_security/keeper_review.html",
                {"decision": result["state"]},
            )
        result = call(
            socket_path, {"op": "review.pending", "agent": operator}, timeout=5
        )
    except (SecretError, OSError):
        return HttpResponse("Keeper could not process the request.", status=503)

    requests = [
        {"grant": grant, "form": ApprovalForm(initial={"grant_id": grant["id"]})}
        for grant in result["grants"]
    ]
    return render(request, "scitex_security/keeper_review.html", {"requests": requests})
