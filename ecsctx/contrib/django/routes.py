"""What an API log line names a request by: its route, its URL path with the
route parameters that are credentials masked, and its user. Shared by the DRF
``api_logging``, the django-ninja logging and ``LoggingContextMiddleware``, and
free of both frameworks, so neither one's absence breaks the other.
"""

from ecsctx.masking import key_field_type, mask_by_field_type


def loggable_path(request):
    """The path, with each route parameter whose name the engine classifies
    masked as that type: ``/v1/cards/<str:token>/`` carries a card token as a
    segment, and ``url.path`` shipped it whole.
    """
    path = request.path
    if (match := request.resolver_match) is None:
        return path
    for name, value in match.kwargs.items():
        # An empty value would match everywhere.
        if (text := str(value)) and (field_type := key_field_type(name)):
            path = _mask_in_path(path, text, mask_by_field_type(text, field_type))
    return path


def _mask_in_path(path, text, mask):
    """``path`` with each segment that is ``text`` masked. Replacing ``text``
    anywhere in the path also hit segments that merely contain it: ``1234``
    beside a token of ``23`` lost its middle, and a token that starts with an
    api key's value kept its tail in clear once the key was masked.
    """
    segments = path.split("/")
    if text in segments:
        return "/".join(mask if segment == text else segment for segment in segments)
    # A value that shares its segment (a regex route's `(?P<token>[^/.]+)\.pdf`)
    # or spans several (`<path:token>`) is masked wherever it appears: a
    # mangled neighbour beats a credential in clear.
    return path.replace(text, mask)


def log_user(user):
    """ECS ``user.*`` fields for an authenticated user, or ``None``.

    Emits ``user.id`` (stable identifier — int pk or SSO uuid) and ``user.name``
    (the username — ``user.name`` is the ECS field for it, see
    https://www.elastic.co/docs/reference/ecs/ecs-user). The root ``user`` block is
    not touched by ``mask_sensitive_data`` (which only scrubs headers/body/payload
    containers), so these values are logged as-is.
    """
    if not (user and getattr(user, "is_authenticated", False)):
        return None

    fields = {"id": str(user.pk)}
    name = user.get_username()
    if name:
        fields["name"] = name
    return fields


def route_of(request):
    """The URL pattern the request matched, e.g. ``/v1/cards/<str:token>/``.

    The path put whatever the URL carries into the message -- a card token, a
    payment id -- so no two lines grouped, and a token is a credential. Every
    request to a view matches the same route. A view called without URL
    resolution (``APIRequestFactory`` in a test) has no match, and names its
    path.
    """
    if (match := request.resolver_match) is None:
        return request.path
    return f"/{match.route}"
