from django.urls import path

from .review import review_view
from .views import history_api, history_view

app_name = "scitex_security_keeper"
urlpatterns = [
    path("", history_view, name="history"),
    path("api/history/", history_api, name="history_api"),
    path("review/", review_view, name="review"),
]
