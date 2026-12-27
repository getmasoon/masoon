"""A complete Django API protected by Masoon: login, logout, sessions, roles, and policies.

The API uses bearer tokens only (``use_cookie=False``, the default). The views never read
session cookies, so they can safely be exempt from Django's CSRF protection.

Run it from the root of the repository with:

    uv run python -m django runserver --settings=examples.django_app.settings

Demo users:

| Username | Password         | Roles  |
|----------|------------------|--------|
| alice    | alice_password   | none   |
| eve      | eve_password     | editor |
| bob      | bob_password     | none   |

Alice writes the posts, Eve is an editor, and Bob is a reader. Post 1 is published and
post 2 is a draft.

The routes and responses are the same as in ``examples/fastapi_app`` and
``examples/flask_app``. Like Flask, Django does not check request bodies, so a missing or
wrongly typed field is answered with 400.

Try it from the command line:

    curl -X POST http://127.0.0.1:8000/login \
        -H "Content-Type: application/json" \
        -d '{"username": "alice", "password": "alice_password"}'

    curl http://127.0.0.1:8000/me -H "Authorization: Bearer <access_token>"
"""

import json
from dataclasses import asdict, replace
from http import HTTPStatus

from django.http import HttpRequest, HttpResponse, JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from examples.django_app.auth import (
    POSTS,
    Post,
    authenticator,
    can_delete,
    can_edit,
    can_read,
    masoon,
    sessions,
)
from masoon import Identity, InvalidCredentialsError, enforce


def bad_request(detail: str) -> JsonResponse:
    """Return a 400 response for a request body that is missing a field or malformed."""
    return JsonResponse({"detail": detail}, status=HTTPStatus.BAD_REQUEST)


def post_not_found() -> JsonResponse:
    """Return the 404 response for a post that does not exist."""
    return JsonResponse({"detail": "Post not found"}, status=HTTPStatus.NOT_FOUND)


def post_response(post: Post) -> JsonResponse:
    """Return the JSON response for a post."""
    return JsonResponse(asdict(post))


def json_string(request: HttpRequest, name: str) -> str | None:
    """Return a string field from the JSON body of the request, or None if it is missing.

    A body that is not JSON, or a field that is not a string, also returns None.
    """
    try:
        data = json.loads(request.body)
    except (UnicodeDecodeError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    value = data.get(name)
    return value if isinstance(value, str) else None


def read_post(identity: Identity, post_id: str) -> HttpResponse:
    """Return the post if the identity may read it."""
    post = POSTS.get(post_id)
    if post is None:
        return post_not_found()
    enforce(can_read, identity, post)
    return post_response(post)


def edit_post(request: HttpRequest, identity: Identity, post_id: str) -> HttpResponse:
    """Change the post's title if the identity may edit it."""
    title = json_string(request, "title")
    if title is None:
        return bad_request("title must be a string")
    post = POSTS.get(post_id)
    if post is None:
        return post_not_found()
    enforce(can_edit, identity, post)
    POSTS[post_id] = changed = replace(post, title=title)
    return post_response(changed)


def delete_post(identity: Identity, post_id: str) -> HttpResponse:
    """Delete the post if the identity may delete it."""
    post = POSTS.get(post_id)
    if post is None:
        return post_not_found()
    enforce(can_delete, identity, post)
    del POSTS[post_id]
    return HttpResponse(status=HTTPStatus.NO_CONTENT)


# Every view is exempt from CSRF because the API never reads cookies (use_cookie=False):
# a bearer header cannot be sent by another website. Keep CSRF protection on for any view
# that reads a session cookie.
#
# Decorator order: csrf_exempt first, then the allowed methods, then Masoon. A request
# with the wrong method gets 405 before any authentication runs.
@csrf_exempt
@require_POST
def login(request: HttpRequest) -> HttpResponse:
    """Log in with a username and password, and return a new session token.

    A wrong password and an unknown username return the same 401 response.
    """
    username = json_string(request, "username")
    password = json_string(request, "password")
    if username is None or password is None:
        return bad_request("username and password must be strings")

    try:
        identity = authenticator.authenticate(username=username, password=password)
    except InvalidCredentialsError:
        return JsonResponse(
            {"detail": "Invalid username or password"},
            status=HTTPStatus.UNAUTHORIZED,
        )
    return JsonResponse({"access_token": sessions.create(identity), "token_type": "bearer"})


@csrf_exempt
@require_POST
@masoon.login_required
def logout(request: HttpRequest) -> HttpResponse:
    """Log out by revoking the session token sent with the request."""
    sessions.revoke(masoon.current_token(request))
    return HttpResponse(status=HTTPStatus.NO_CONTENT)


@csrf_exempt
@require_GET
@masoon.login_required
def me(request: HttpRequest) -> HttpResponse:
    """Return the ID and username of the logged-in user."""
    identity = masoon.current_identity(request)
    return JsonResponse({"id": identity.id, "username": identity.username})


@csrf_exempt
@require_http_methods(["GET", "PUT", "DELETE"])
@masoon.login_required
def post_detail(request: HttpRequest, post_id: str) -> HttpResponse:
    """Read, edit, or delete a post, depending on the request method.

    GET returns a published post or the author's own draft. PUT changes the title, for
    editors and the author. DELETE removes the author's own draft.
    """
    identity = masoon.current_identity(request)
    if request.method == "GET":
        return read_post(identity, post_id)
    if request.method == "PUT":
        return edit_post(request, identity, post_id)
    # require_http_methods only lets GET, PUT, and DELETE through, so this is DELETE.
    return delete_post(identity, post_id)


@csrf_exempt
@require_POST
@masoon.require_permission("posts:publish")
def publish_post(_request: HttpRequest, post_id: str) -> HttpResponse:
    """Publish a post. Only users with the posts:publish permission can do this.

    Publishing a post that is already published returns it unchanged. The request itself
    is not needed: the decorator has already checked the session and the permission.
    """
    post = POSTS.get(post_id)
    if post is None:
        return post_not_found()
    POSTS[post_id] = published = replace(post, published=True)
    return post_response(published)
