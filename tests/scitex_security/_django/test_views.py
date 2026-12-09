"""Exercise the actual Django URL and session stack in a separate interpreter."""

import json
import subprocess
import sys
from pathlib import Path

import pytest


def test_history_console_requires_operator_and_projects_only_history(tmp_path):
    # Arrange
    pytest.importorskip("django")
    # Act
    result = subprocess.run([sys.executable, __file__, str(tmp_path)], timeout=30)
    # Assert
    assert result.returncode == 0


def _exercise_console():
    import django
    from django.conf import settings

    scratch = Path(sys.argv[1])
    snapshot = scratch / "history-test.json"
    data = {
        "total": 1,
        "events": [
            {
                "ts": "2026-12-09T02:30:00Z",
                "event": "used",
                "agent": "<operator-example>",
            }
        ],
    }
    snapshot.write_text(json.dumps(data))
    settings.configure(
        SECRET_KEY="synthetic-console-test",
        ALLOWED_HOSTS=["testserver"],
        ROOT_URLCONF="scitex_security._django.urls",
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
        SCITEX_SECURITY_KEEPER_HISTORY_FILE=snapshot,
        DEFAULT_AUTO_FIELD="django.db.models.BigAutoField",
    )
    django.setup()
    from django.contrib.auth import get_user_model
    from django.core.management import call_command
    from django.test import Client

    call_command("migrate", verbosity=0)
    user_model = get_user_model()
    viewer = user_model.objects.create_user(username="staff", is_staff=True)
    operator = user_model.objects.create_superuser(username="operator")
    inactive = user_model.objects.create_superuser(username="disabled", is_active=False)
    client = Client()
    assert client.get("/api/snapshots/latest/").status_code == 403
    client.force_login(viewer)
    assert client.get("/").status_code == 403
    assert client.get("/api/snapshots/latest/").status_code == 403
    client.force_login(inactive)
    assert client.get("/api/snapshots/latest/").status_code == 403
    client.force_login(operator)
    response = client.get("/api/snapshots/latest/")
    assert response.status_code == 200
    assert response.json() == data
    missing = client.get("/api/snapshots/unknown/")
    assert missing.status_code == 404
    assert missing.json()["error"]["code"] == "scitex-security.snapshot_not_found"
    assert "no-store" in response.headers["Cache-Control"]
    page = client.get("/")
    assert page.status_code == 200
    assert b"&lt;operator-example&gt;" in page.content
    assert b"<operator-example>" not in page.content
    response = client.post("/api/snapshots/latest/")
    assert response.status_code == 405 and response.headers["Allow"] == "GET"
    assert response.json()["error"]["code"] == "scitex-security.method_not_allowed"
    data["events"][0]["body"] = "should never be published"
    snapshot.write_text(json.dumps(data))
    assert client.get("/api/snapshots/latest/").status_code == 503
    assert client.get("/").status_code == 503
    assert "should never" not in client.get("/api/snapshots/latest/").content.decode()
    snapshot.unlink()
    assert client.get("/api/snapshots/latest/").status_code == 503


if __name__ == "__main__":
    _exercise_console()
