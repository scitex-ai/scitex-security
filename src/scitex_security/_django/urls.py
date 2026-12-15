try:
    from django.urls import path
except ImportError as exc:
    raise ImportError(
        "Keeper Web support needs Django. Install scitex-security[all]."
    ) from exc

from .review import review_view
from .views import history_api, history_view

app_name = "scitex_security_keeper"
urlpatterns = [
    path("", history_view, name="history"),
    path("api/snapshots/<slug:snapshot_id>/", history_api, name="history_api"),
    path("review/", review_view, name="review"),
    path("api/reviews/", review_view, {"as_json": True}, name="review_api"),
]
