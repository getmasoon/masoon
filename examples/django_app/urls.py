"""URL patterns for the Django example.

The URLs have no trailing slash, the same as in the FastAPI and Flask examples.
"""

from django.urls import path

from examples.django_app import views

urlpatterns = [
    path("login", views.login, name="login"),
    path("logout", views.logout, name="logout"),
    path("me", views.me, name="me"),
    # One view handles GET, PUT, and DELETE: Django routes by URL, not by method.
    path("posts/<str:post_id>", views.post_detail, name="post_detail"),
    path("posts/<str:post_id>/publish", views.publish_post, name="publish_post"),
]
