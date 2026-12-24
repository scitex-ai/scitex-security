"""Django review integration through the real Keeper Unix protocol."""

import os
import socket
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

import pytest


def test_review_uses_operator_session_csrf_and_keeper_factors():
    # Arrange
    pytest.importorskip("django")
    # Act
    result = subprocess.run([sys.executable, __file__], timeout=60)
    # Assert
    assert result.returncode == 0


def _exercise_review():
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "secret"))
    import django
    from _grant_fixtures import (
        CALLER,
        FakeChannel,
        FakeClock,
        GrantEnv,
        _kill,
        app_code,
        enroll,
    )
    from django.conf import settings

    from scitex_security.secret._grant_broker import _answer

    with tempfile.TemporaryDirectory(prefix="keeper-review-") as directory:
        base = Path(directory)
        environment = GrantEnv(base / "fixture")
        os.environ["GNUPGHOME"] = str(environment.keeper_home)
        environment.put()
        clock = FakeClock()
        enroll(environment, clock)
        channel = FakeChannel()
        engine = environment.engine(channel, clock, factors=("code", "totp"))
        grant = engine.request("tmp-token", "Review this test operation", "2m", CALLER)
        roles = {
            "allowed": None,
            "relay": set(),
            "admin": set(),
            "review": {os.getuid()},
        }
        socket_path = base / "review.socket"
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(socket_path))
        server.listen()
        server.settimeout(0.1)
        stop = threading.Event()

        def broker():
            while not stop.is_set():
                try:
                    peer, _ = server.accept()
                except TimeoutError:
                    continue
                with peer:
                    _answer(engine, peer, roles)

        worker = threading.Thread(target=broker, daemon=True)
        worker.start()
        settings.configure(
            SECRET_KEY="synthetic-console-test",
            ALLOWED_HOSTS=["testserver"],
            ROOT_URLCONF=__name__,
            INSTALLED_APPS=[
                "django.contrib.auth",
                "django.contrib.contenttypes",
                "django.contrib.sessions",
                "scitex_security._django",
            ],
            MIDDLEWARE=[
                "django.contrib.sessions.middleware.SessionMiddleware",
                "django.contrib.auth.middleware.AuthenticationMiddleware",
            ],
            TEMPLATES=[
                {
                    "BACKEND": "django.template.backends.django.DjangoTemplates",
                    "APP_DIRS": True,
                }
            ],
            DATABASES={
                "default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}
            },
            SCITEX_SECURITY_KEEPER_REVIEW_SOCKET=socket_path,
            DEFAULT_AUTO_FIELD="django.db.models.BigAutoField",
        )
        django.setup()
        from django.contrib.auth import get_user_model
        from django.core.management import call_command
        from django.test import Client, override_settings
        from django.urls import include, path

        sys.modules[__name__].urlpatterns = [
            path("keeper/", include("scitex_security._django.urls"))
        ]
        call_command("migrate", verbosity=0)
        operator = get_user_model().objects.create_superuser(username="operator")
        staff = get_user_model().objects.create_user(username="staff", is_staff=True)
        client = Client(enforce_csrf_checks=True)
        url = "/keeper/review/"

        try:
            assert client.get(url).status_code == 403
            client.force_login(staff)
            assert client.get(url).status_code == 403
            client.force_login(operator)
            response = client.get(url)
            assert (
                response.status_code == 200
                and b"Review this test operation" in response.content
            )
            assert b'name="totp"' in response.content
            assert b"request_code" not in response.content
            proof = {"grant_id": grant.id, "totp": app_code(clock)}
            assert client.post(url, proof).status_code == 403
            token = client.cookies["csrftoken"].value
            response = client.post(url, proof, HTTP_X_CSRFTOKEN=token)
            assert (
                response.status_code == 200
                and b"The Keeper approved this request" in response.content
            )
            approval = next(
                record
                for record in engine.state.read_audit()
                if record["event"] == "console-review"
            )
            assert approval["by_agent"] == f"operator-{operator.pk}"
            assert approval.keys().isdisjoint({"request_code", "totp"})
            assert client.post(url, proof, HTTP_X_CSRFTOKEN=token).status_code == 503

            clock.advance(121)
            api_grant = engine.request("tmp-token", "Review through JSON", "2m", CALLER)
            api = "/keeper/api/reviews/"
            api_client = Client(enforce_csrf_checks=True)
            assert api_client.get(api).status_code == 403
            api_client.force_login(staff)
            assert api_client.get(api).status_code == 403
            api_client.force_login(operator)
            response = api_client.get(api)
            assert response.status_code == 200
            assert "no-store" in response.headers["Cache-Control"]
            (pending,) = response.json()["grants"]
            assert pending["id"] == api_grant.id
            assert pending.keys().isdisjoint({"request_code", "totp", "value"})
            token = api_client.cookies["csrftoken"].value
            proof = {"grant_id": api_grant.id, "totp": app_code(clock)}
            assert api_client.post(api, proof).status_code == 403
            response = api_client.post(api, proof, HTTP_X_CSRFTOKEN=token)
            assert response.status_code == 200
            assert response.json() == {
                "id": api_grant.id,
                "state": "approved",
                "reason": "",
            }
            assert "no-store" in response.headers["Cache-Control"]
            assert api_client.get(api).json() == {"grants": []}
            assert (
                api_client.post(api, proof, HTTP_X_CSRFTOKEN=token).status_code == 503
            )

            # Refuse with one tap: no authenticator code needed.
            clock.advance(121)
            refused = engine.request("tmp-token", "Refuse this one", "2m", CALLER)
            token = client.cookies["csrftoken"].value
            response = client.post(
                url,
                {"grant_id": refused.id, "decision": "refuse"},
                HTTP_X_CSRFTOKEN=token,
            )
            assert response.status_code == 200 and b"was refused" in response.content
            assert engine.status(CALLER, include_closed=True)[-1].state == "denied"

            # A keeper on another host: through the real relay-review command.
            clock.advance(121)
            remote = engine.request("tmp-token", "Approve via the relay", "2m", CALLER)
            relay = [
                sys.executable,
                "-m",
                "scitex_security",
                "secret",
                "relay-review",
                "--socket",
                str(socket_path),
            ]
            with override_settings(
                SCITEX_SECURITY_KEEPER_REVIEW_SOCKET=None,
                SCITEX_SECURITY_KEEPER_REVIEW_RELAY=relay,
            ):
                (pending,) = api_client.get(api).json()["grants"]
                assert pending["id"] == remote.id
                token = api_client.cookies["csrftoken"].value
                response = api_client.post(
                    api,
                    {"grant_id": remote.id, "totp": app_code(clock)},
                    HTTP_X_CSRFTOKEN=token,
                )
                assert response.json()["state"] == "approved", response.content
            with override_settings(
                SCITEX_SECURITY_KEEPER_REVIEW_RELAY=relay,
            ):
                # Both transports at once is a configuration error.
                assert api_client.get(api).status_code == 503
            print(
                "Real Django session and CSRF, Unix peer role, TOTP-only approval, "
                "one-tap refusal, relay-review transport and replay rejection passed"
            )
        finally:
            stop.set()
            worker.join(timeout=2)
            server.close()
            _kill(environment.keeper_home)
            _kill(environment.agent_home)


if __name__ == "__main__":
    _exercise_review()
