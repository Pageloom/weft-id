"""OAuth2 authorization and token endpoints.

Architectural Note: this module contains a direct ``log_event()`` call for the
``user_signed_out`` event raised when the user confirms a relying party's
demand for re-authentication (``prompt=login``, an exceeded ``max_age``, or an
``id_token_hint`` for another user). Like ``routers/auth/logout.py``, this is
session termination at the HTTP boundary, an accepted exception to the "event
logging in services" pattern.
"""

import base64
import binascii
import json
import secrets
import time
from dataclasses import asdict, dataclass, fields, replace
from datetime import UTC, datetime
from typing import Annotated
from urllib.parse import unquote, urlencode

import oauth2
import services.oauth2 as oauth2_service
import services.oauth2_client_auth as oauth2_client_auth_service
import services.oauth2_device as oauth2_device_service
import services.oauth2_par as oauth2_par_service
import services.oauth2_request_objects as oauth2_request_objects_service
import services.oauth2_tokens as oauth2_tokens_service
import services.oidc as oidc_service
from dependencies import get_current_user, get_tenant_id_from_request, require_current_user
from fastapi import APIRouter, Depends, Form, Query, Request
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from middleware.csrf import make_csrf_token_func
from routers._user_display import with_primary_email
from routers.auth.logout import end_oidc_session_quietly, frontchannel_logout_response
from routers.saml_idp._helpers import PENDING_OAUTH2_AUTHORIZE_KEY
from schemas.oauth2 import (
    DeviceAuthorizationResponse,
    PushedAuthorizationResponse,
    TokenErrorResponse,
    TokenResponse,
)
from services.event_log import log_event
from services.exceptions import ForbiddenError, RateLimitError, UnauthorizedError, ValidationError
from services.oidc.claims import SCOPE_OPENID, parse_scope
from utils.csp import csp_origin, csp_origins
from utils.csp_nonce import get_csp_nonce
from utils.ratelimit import MINUTE, ratelimit
from utils.redirects import safe_redirect
from utils.request_metadata import extract_remote_address, extract_request_metadata
from utils.session import ensure_session_id
from utils.templates import templates
from utils.urls import tenant_base_url

# Maximum age for authorization requests (10 minutes)
AUTH_REQUEST_MAX_AGE_SECONDS = 600

# Session key for an authorization request waiting on the user to confirm a
# forced re-authentication (``/oauth2/authorize/reauthenticate``).
PENDING_REAUTH_KEY = "oauth2_pending_reauth"

# ``prompt`` values (OpenID Connect Core 1.0, section 3.1.2.1). Values that
# demand a fresh authentication even when a session exists.
REAUTH_PROMPT_VALUES = frozenset({"login", "select_account"})

# The only response type the authorization endpoint issues.
SUPPORTED_RESPONSE_TYPES = frozenset({"code"})

# RFC 8628 section 3.4: the device authorization grant's grant_type value.
DEVICE_CODE_GRANT_TYPE = oauth2.DEVICE_CODE_GRANT_TYPE

# Device authorization requests per client IP per minute. The endpoint is
# public for public clients (client_id alone) and each request stores a row
# and an audit event.
DEVICE_AUTHORIZATION_RATE_LIMIT = 30

# Failed client-secret authentications per client IP per minute, across the
# token, introspection, revocation, device authorization and PAR endpoints.
# Each attempt against an existing client costs a secret-hash verification.
# Only failures count, so a resource server introspecting at volume with a
# valid secret is never throttled.
CLIENT_AUTH_FAILURE_RATE_LIMIT = 30
_CLIENT_AUTH_FAILURE_KEY = "oauth2_client_auth_failed:tenant:{tenant_id}:ip:{ip}"

# Upper bound for ``state``, matching the parameter's max_length.
_MAX_STATE_LENGTH = 2048

# How the authorization response is delivered (OAuth 2.0 Multiple Response
# Type Encoding Practices; OAuth 2.0 Form Post Response Mode). ``query`` is the
# default for ``response_type=code``.
DEFAULT_RESPONSE_MODE = "query"
SUPPORTED_RESPONSE_MODES = frozenset({"query", "form_post"})

router = APIRouter(prefix="/oauth2", tags=["oauth2"], include_in_schema=False)


# ============================================================================
# Authorization Endpoint (GET/POST /oauth2/authorize)
# ============================================================================


@dataclass(frozen=True)
class AuthorizeParams:
    """The authorization request parameters, identical for GET and POST.

    Every OpenID Connect Core 1.0 section 3.1.2.1 parameter is declared so the
    request can be stashed and resumed after login without loss. Parameters
    that are accepted but have no effect today (``display``, ``ui_locales``,
    ``claims_locales``, ``acr_values``) are kept so a resumed request is the
    request the RP sent.
    """

    client_id: str | None = None
    redirect_uri: str | None = None
    response_type: str | None = None
    state: str | None = None
    scope: str | None = None
    nonce: str | None = None
    code_challenge: str | None = None
    code_challenge_method: str | None = None
    prompt: str | None = None
    max_age: str | None = None
    login_hint: str | None = None
    id_token_hint: str | None = None
    request_object: str | None = None  # the ``request`` parameter
    request_uri: str | None = None
    response_mode: str | None = None
    display: str | None = None
    ui_locales: str | None = None
    claims_locales: str | None = None
    acr_values: str | None = None

    def as_query(self, *, strip_reauth: bool = False) -> list[tuple[str, str]]:
        """Return the present parameters as query pairs, in declaration order.

        With ``strip_reauth`` the parameters that demanded a fresh login
        (``prompt=login``/``select_account`` and ``max_age``) are removed, so
        the request resumed after that login does not demand another one.
        """
        pairs: list[tuple[str, str]] = []
        for name, value in asdict(self).items():
            if value is None:
                continue
            key = "request" if name == "request_object" else name
            if strip_reauth:
                if key == "max_age":
                    continue
                if key == "prompt":
                    value = " ".join(v for v in value.split() if v not in REAUTH_PROMPT_VALUES)
                    if not value:
                        continue
            pairs.append((key, value))
        return pairs


# The fields a pushed request carries (everything but the client_id, which
# comes from the front-channel request, and the request object references,
# which are resolved before the request is stored).
_PUSHED_FIELDS = frozenset(
    {f.name for f in fields(AuthorizeParams)} - {"client_id", "request_object", "request_uri"}
)


@router.get("/authorize", response_class=HTMLResponse)
def authorize_page(
    request: Request,
    tenant_id: Annotated[str, Depends(get_tenant_id_from_request)],
    user: Annotated[dict | None, Depends(get_current_user)],
    client_id: Annotated[str | None, Query(max_length=255)] = None,
    redirect_uri: Annotated[str | None, Query(max_length=2048)] = None,
    response_type: Annotated[str | None, Query(max_length=50)] = None,
    state: Annotated[str | None, Query(max_length=2048)] = None,
    scope: Annotated[str | None, Query(max_length=500)] = None,
    nonce: Annotated[str | None, Query(max_length=512)] = None,
    code_challenge: Annotated[str | None, Query(max_length=255)] = None,
    code_challenge_method: Annotated[str | None, Query(max_length=50)] = None,
    prompt: Annotated[str | None, Query(max_length=50)] = None,
    max_age: Annotated[str | None, Query(max_length=20)] = None,
    login_hint: Annotated[str | None, Query(max_length=320)] = None,
    id_token_hint: Annotated[str | None, Query(max_length=8192)] = None,
    request_object: Annotated[str | None, Query(alias="request", max_length=8192)] = None,
    request_uri: Annotated[str | None, Query(max_length=2048)] = None,
    response_mode: Annotated[str | None, Query(max_length=50)] = None,
    display: Annotated[str | None, Query(max_length=50)] = None,
    ui_locales: Annotated[str | None, Query(max_length=255)] = None,
    claims_locales: Annotated[str | None, Query(max_length=255)] = None,
    acr_values: Annotated[str | None, Query(max_length=255)] = None,
):
    """
    OAuth2/OIDC authorization endpoint (GET).

    Validates the request, authenticates the user (sending them through the
    login flow with this request stashed in the session when needed), then
    shows the consent page. See ``_handle_authorize_request`` for the order
    of operations and the ``prompt``/``max_age``/hint semantics.

    Query Parameters (OpenID Connect Core 1.0, section 3.1.2.1):
        client_id: OAuth2 client ID (required; invalid values render an error page)
        redirect_uri: Registered redirect URI (required; exact match; invalid
            values render an error page and never redirect)
        response_type: Must be "code"
        state: Opaque value echoed back to the RP
        scope: Space-delimited scopes (e.g. "openid profile email")
        nonce: OIDC nonce, bound to the resulting ID token
        code_challenge: PKCE code challenge
        code_challenge_method: PKCE method (S256 or plain)
        prompt: none | login | consent | select_account (space-separated)
        max_age: Maximum authentication age in seconds
        login_hint: Pre-fills the email step of the login page
        id_token_hint: A WeftID-issued ID token identifying the expected user
        request: A request object (a JWT signed RS256/PS256/ES256 with one of
            the client's registered keys) carrying any of these parameters;
            its values replace the query's (OpenID Connect Core 1.0 section 6)
        request_uri: An https URL the client registered in request_uris,
            where WeftID fetches the request object. Not with request.
            Refusals are invalid_request_object / invalid_request_uri.
        response_mode: query (default) or form_post; decides how the code or
            error is delivered to the redirect_uri. Other values are
            invalid_request.
        display, ui_locales, claims_locales, acr_values: Accepted and ignored
    """
    return _handle_authorize_request(
        request,
        tenant_id,
        user,
        AuthorizeParams(
            client_id=client_id,
            redirect_uri=redirect_uri,
            response_type=response_type,
            state=state,
            scope=scope,
            nonce=nonce,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
            prompt=prompt,
            max_age=max_age,
            login_hint=login_hint,
            id_token_hint=id_token_hint,
            request_object=request_object,
            request_uri=request_uri,
            response_mode=response_mode,
            display=display,
            ui_locales=ui_locales,
            claims_locales=claims_locales,
            acr_values=acr_values,
        ),
    )


@router.post("/authorize", response_class=HTMLResponse)
def authorize_post(
    request: Request,
    tenant_id: Annotated[str, Depends(get_tenant_id_from_request)],
    user: Annotated[dict | None, Depends(get_current_user)],
    client_id: Annotated[str | None, Form(max_length=255)] = None,
    redirect_uri: Annotated[str | None, Form(max_length=2048)] = None,
    response_type: Annotated[str | None, Form(max_length=50)] = None,
    state: Annotated[str | None, Form(max_length=2048)] = None,
    scope: Annotated[str | None, Form(max_length=500)] = None,
    nonce: Annotated[str | None, Form(max_length=512)] = None,
    code_challenge: Annotated[str | None, Form(max_length=255)] = None,
    code_challenge_method: Annotated[str | None, Form(max_length=50)] = None,
    prompt: Annotated[str | None, Form(max_length=50)] = None,
    max_age: Annotated[str | None, Form(max_length=20)] = None,
    login_hint: Annotated[str | None, Form(max_length=320)] = None,
    id_token_hint: Annotated[str | None, Form(max_length=8192)] = None,
    request_object: Annotated[str | None, Form(alias="request", max_length=8192)] = None,
    request_uri: Annotated[str | None, Form(max_length=2048)] = None,
    response_mode: Annotated[str | None, Form(max_length=50)] = None,
    display: Annotated[str | None, Form(max_length=50)] = None,
    ui_locales: Annotated[str | None, Form(max_length=255)] = None,
    claims_locales: Annotated[str | None, Form(max_length=255)] = None,
    acr_values: Annotated[str | None, Form(max_length=255)] = None,
):
    """
    OAuth2/OIDC authorization endpoint (POST).

    Accepts the same parameters as the GET form, as form-encoded body fields
    (OpenID Connect Core 1.0, section 3.1.2.1 permits either method), and
    behaves identically. This path is exempt from CSRF validation because the
    request originates at the relying party; it is validated against the
    client's registration, never trusted from the session. The consent form
    submits to ``/oauth2/authorize/decision``, not here.

    Form Data: see ``authorize_page`` for the parameter list.
    """
    return _handle_authorize_request(
        request,
        tenant_id,
        user,
        AuthorizeParams(
            client_id=client_id,
            redirect_uri=redirect_uri,
            response_type=response_type,
            state=state,
            scope=scope,
            nonce=nonce,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
            prompt=prompt,
            max_age=max_age,
            login_hint=login_hint,
            id_token_hint=id_token_hint,
            request_object=request_object,
            request_uri=request_uri,
            response_mode=response_mode,
            display=display,
            ui_locales=ui_locales,
            claims_locales=claims_locales,
            acr_values=acr_values,
        ),
    )


def _handle_authorize_request(
    request: Request,
    tenant_id: str,
    user: dict | None,
    params: AuthorizeParams,
) -> Response:
    """Process an authorization request (shared by GET and POST).

    Order of operations, per OpenID Connect Core 1.0 section 3.1.2.2 to
    3.1.2.4 and RFC 6749 section 4.1.2.1:

    1. ``client_id`` and ``redirect_uri`` are validated first. A failure here
       renders the error page and never redirects, because there is no
       trustworthy place to redirect to. This happens before any session
       check so an unauthenticated request with a bad client is not bounced
       through login. A pushed request (a PAR ``request_uri``, RFC 9126) or a
       request object (``request`` / ``request_uri``) is resolved between the
       two, because it may carry the ``redirect_uri``; from then on the
       request is its pushed or merged parameters, so the login stash and
       everything below never see the object itself. A client that requires
       PAR is refused anything else.
    2. Every other parameter error is reported to the RP at the (now
       verified) ``redirect_uri`` with ``error`` and ``state``, delivered per
       ``response_mode`` (a redirect with a query, or an auto-submitting form
       POST for ``form_post``).
    3. Authentication: no session and ``prompt=none`` is ``login_required``;
       no session otherwise stashes the request and enters the login flow.
       ``prompt=login``/``select_account``, an exceeded ``max_age``, or an
       ``id_token_hint`` for a different user force a fresh local login
       (``_reauthenticate``) unless ``prompt=none`` (``login_required``).
    4. Access control for OIDC-enabled clients (error page, or
       ``access_denied`` under ``prompt=none``).
    5. Consent: a remembered grant covering every requested scope issues the
       code directly (``prompt=none`` answers ``consent_required`` otherwise;
       ``prompt=consent`` always shows the page). Everything else renders the
       consent page, which marks the scopes already allowed.
    """
    # -- 1. Client and redirect_uri: error page, never a redirect -------------
    if not params.client_id:
        return _error_page(request, "Invalid client_id", "The client_id parameter is required.")

    client = oauth2_service.get_client_by_client_id(tenant_id, params.client_id)
    if not client:
        return _error_page(
            request, "Invalid client_id", "The client_id provided is not registered."
        )

    # Verify client type is 'normal' (authorization code flow only) and that the
    # client is active. A deactivated client must not render a WeftID-branded
    # consent page or receive an authorization code, even though the token
    # endpoint would later reject the exchange. The error text is identical to
    # the client_type rejection so the page does not disclose whether a client_id
    # exists-but-is-deactivated versus is-the-wrong-type.
    if (
        client["client_type"] != "normal"
        or client.get("is_public")
        or not client.get("is_active", True)
    ):
        return _error_page(
            request, "Unauthorized client", "This client is not authorized for this flow."
        )

    pushed = oauth2_par_service.is_pushed_request_uri(params.request_uri)
    if pushed:
        try:
            if params.request_object is not None:
                raise ValidationError(
                    message="Send either request or request_uri, not both.",
                    code="invalid_request",
                )
            carried = oauth2_par_service.redeem_pushed_request(
                tenant_id, client, params.request_uri or ""
            )
        except ValidationError as exc:
            return _request_object_refused(request, client, params, exc, title="Invalid request")
        # RFC 9126 section 4: only the pushed parameters count; anything else
        # in the front-channel request is ignored.
        params = AuthorizeParams(
            **{k: v for k, v in carried.items() if k in _PUSHED_FIELDS},
            client_id=params.client_id,
        )
    elif client.get("require_pushed_authorization_requests"):
        return _request_object_refused(
            request,
            client,
            params,
            ValidationError(
                message="This client must use pushed authorization requests.",
                code="invalid_request",
            ),
            title="Invalid request",
        )
    elif params.request_object is not None or params.request_uri is not None:
        try:
            carried = oauth2_request_objects_service.resolve_request_object(
                tenant_id,
                client,
                request_object=params.request_object,
                request_uri=params.request_uri,
                issuer=tenant_base_url(request),
                query_client_id=params.client_id,
                query_response_type=params.response_type,
            )
        except ValidationError as exc:
            return _request_object_refused(request, client, params, exc)
        params = replace(params, **carried, request_object=None, request_uri=None)

    if not params.redirect_uri:
        return _error_page(
            request, "Invalid redirect_uri", "The redirect_uri parameter is required."
        )
    if params.redirect_uri not in (client["redirect_uris"] or []):
        return _error_page(
            request, "Invalid redirect_uri", "The redirect_uri does not match registered URIs."
        )
    redirect_uri = params.redirect_uri
    state = params.state

    # -- 2. Remaining parameters: error response to the verified redirect_uri -
    # The response mode is settled first because it decides how every later
    # response (errors included) reaches the RP. An unsupported mode is itself
    # reported in the default mode.
    response_mode = params.response_mode or DEFAULT_RESPONSE_MODE
    if response_mode not in SUPPORTED_RESPONSE_MODES:
        return _RpResponse(request, redirect_uri, state, DEFAULT_RESPONSE_MODE).error(
            "invalid_request", "Unsupported response_mode. Use query or form_post."
        )
    rp = _RpResponse(request, redirect_uri, state, response_mode)

    parameter_error = _parameter_error(params)
    if parameter_error is not None:
        return rp.error(*parameter_error)

    prompts = set(params.prompt.split()) if params.prompt else set()
    prompt_none = "none" in prompts
    max_age = _parse_max_age(params.max_age)

    hint_claims: dict | None = None
    if params.id_token_hint is not None:
        hint_claims = oidc_service.verify_id_token_hint(
            tenant_id=tenant_id,
            issuer=tenant_base_url(request),
            client_id=client["client_id"],
            id_token=params.id_token_hint,
        )
        if hint_claims is None:
            return rp.error(
                "invalid_request", "The id_token_hint could not be verified for this client."
            )

    # -- 3. Authentication ----------------------------------------------------
    if not user:
        if prompt_none:
            return rp.error("login_required", "The user is not authenticated.")
        # Stash the full authorize request (a server-built relative path, never
        # a client-supplied redirect target) so the login flow can resume it.
        # ``get_post_auth_redirect`` only honours a rooted ``/oauth2/authorize?``
        # path, and login completion carries the key across session
        # regeneration. Without this, an RP-initiated login ends on the
        # dashboard and the authorization request is lost.
        request.session[PENDING_OAUTH2_AUTHORIZE_KEY] = _pending_authorize_path(
            tenant_id, client, params, pushed=pushed
        )
        return _login_redirect(params.login_hint)

    if user.get("force_profile_completion"):
        # Same gate as ``require_current_user``: the profile must be completed
        # before any authenticated page, the consent page included.
        if prompt_none:
            return rp.error(
                "interaction_required", "The user must complete their profile before authorizing."
            )
        return RedirectResponse(url="/account/profile", status_code=303)

    reauth_reason: str | None = None
    if prompts & REAUTH_PROMPT_VALUES:
        reauth_reason = "prompt"
    elif max_age is not None and _max_age_exceeded(request.session, max_age):
        reauth_reason = "max_age"
    elif hint_claims is not None and not oidc_service.subject_matches(
        client, str(user["id"]), hint_claims["sub"]
    ):
        reauth_reason = "id_token_hint"
    if reauth_reason is not None:
        if prompt_none:
            return rp.error("login_required", "The user must authenticate again.")
        return _reauthenticate_page(
            request, tenant_id, user, client, params, rp, reauth_reason, pushed=pushed
        )

    # -- 4. Access control ----------------------------------------------------
    # Group-based access control for OIDC-enabled clients ONLY. Plain OAuth2
    # clients are never gated (unchanged behavior). Enforced here, before any
    # authorization code can be issued, so a denied user never sees the consent
    # page and never receives a code/token. The denial is user-visible (error
    # page) and audited (oidc_access_denied).
    if client.get("oidc_enabled") and not oidc_service.user_can_access_client(
        tenant_id=tenant_id,
        user_id=user["id"],
        client_uuid=str(client["id"]),
        client_id=client["client_id"],
        client_name=client.get("name"),
    ):
        if prompt_none:
            return rp.error("access_denied", "The user does not have access.")
        return _error_page(
            request,
            "Access denied",
            "You do not have access to this application. "
            "Contact your administrator to request access.",
            status_code=403,
        )

    # -- 5. Consent -----------------------------------------------------------
    scopes = parse_scope(params.scope)
    granted_scopes = oidc_service.get_granted_scopes(tenant_id, str(client["id"]), user["id"])
    covered = granted_scopes is not None and scopes <= granted_scopes
    if prompt_none and not covered:
        return rp.error("consent_required", "The user has not consented to this client and scope.")
    if covered and "consent" not in prompts:
        # A remembered grant covers the request: no UI (OpenID Connect Core
        # 3.1.2.1; ``prompt=consent`` is the RP's way to ask for the page).
        return _issue_code(
            rp,
            tenant_id,
            client=client,
            user=user,
            code_challenge=params.code_challenge,
            code_challenge_method=params.code_challenge_method,
            scope=params.scope,
            nonce=params.nonce,
        )

    # Requested scopes to display on the consent page for OIDC requests, paired
    # with a human-readable description and whether the user already allowed
    # them. Unknown scopes fall back to their raw name so nothing requested is
    # hidden from the user.
    requested_scopes = [
        {
            "name": s,
            "description": oidc_service.SCOPE_DESCRIPTIONS.get(s, s),
            "granted": s in (granted_scopes or set()),
        }
        for s in sorted(scopes)
    ]

    # Generate unique auth request ID and store parameters in session
    auth_request_id = secrets.token_urlsafe(32)

    # Store authorization request parameters (for validation on POST).
    # Reassign the top-level key so SessionMiddleware marks the session
    # modified (nested mutations do not trigger save in starlette 1.0+).
    auth_requests = dict(request.session.get("oauth2_auth_requests") or {})
    auth_requests[auth_request_id] = {
        "client_id": client["client_id"],
        "redirect_uri": redirect_uri,
        "state": state,
        "code_challenge": params.code_challenge,
        "code_challenge_method": params.code_challenge_method,
        "scope": params.scope,
        "nonce": params.nonce,
        "response_mode": response_mode,
        "created_at": time.time(),
    }
    request.session["oauth2_auth_requests"] = auth_requests

    # Allow the consent form's redirect chain to leave this origin. Chromium
    # applies the consent page's CSP ``form-action`` to every hop that follows
    # the form POST, so the 303 to the client's redirect_uri (and the client's
    # own follow-up redirect on that origin) would be refused under the default
    # ``form-action 'self'``. The redirect_uri was matched exactly against the
    # client's registered URIs above; allow its origin, mirroring the SAML IdP
    # SSO post binding (``routers.saml_idp.sso``).
    request.state.csp_form_action_url = _form_action_origin(redirect_uri)

    # A registered logo (an https URI, validated at registration or by the
    # admin) is loaded from the client's own origin; allow just that origin.
    if client.get("logo_uri"):
        request.state.csp_img_src_origins = csp_origins([client["logo_uri"]])

    # Show authorization page
    return templates.TemplateResponse(
        request,
        "oauth2_authorize.html",
        {
            "client": client,
            "user": with_primary_email(user),
            "auth_request_id": auth_request_id,
            "redirect_uri": redirect_uri,
            "requested_scopes": requested_scopes,
            "nav": {},
            "csrf_token": make_csrf_token_func(request),
            "csp_nonce": get_csp_nonce(request),
        },
    )


def _error_page(
    request: Request, error: str, error_description: str, *, status_code: int = 200
) -> Response:
    """Render the WeftID-branded authorization error page (no redirect)."""
    return templates.TemplateResponse(
        request,
        "oauth2_error.html",
        {
            "error": error,
            "error_description": error_description,
            "nav": {},
            "csp_nonce": get_csp_nonce(request),
        },
        status_code=status_code,
    )


def _append_query(redirect_uri: str, pairs: list[tuple[str, str]]) -> str:
    """Append percent-encoded query pairs to a registered redirect_uri,
    joining with ``&`` when the registered URI already carries a query."""
    separator = "&" if "?" in redirect_uri else "?"
    return f"{redirect_uri}{separator}{urlencode(pairs)}"


@dataclass(frozen=True)
class _RpResponse:
    """Where and how the authorization response reaches the RP.

    Only built once ``redirect_uri`` has been matched against the client's
    registration, so both delivery paths send the user agent to a verified
    URI. ``query`` redirects with the parameters in the query string;
    ``form_post`` renders a page that POSTs them there as form fields
    (OAuth 2.0 Form Post Response Mode), so the code never appears in a URL.
    """

    request: Request
    redirect_uri: str
    state: str | None
    response_mode: str

    def error(self, error: str, error_description: str) -> Response:
        """Deliver an OAuth2 error response (RFC 6749 section 4.1.2.1)."""
        return self.deliver([("error", error), ("error_description", error_description)])

    def deliver(self, pairs: list[tuple[str, str]]) -> Response:
        """Deliver the response parameters, echoing ``state`` when present."""
        if self.state:
            pairs = [*pairs, ("state", self.state)]
        if self.response_mode == "form_post":
            return _form_post_response(self.request, self.redirect_uri, pairs)
        # redirect-ok: registered OAuth2 redirect_uri
        return RedirectResponse(url=_append_query(self.redirect_uri, pairs), status_code=303)


def _form_post_response(
    request: Request, redirect_uri: str, pairs: list[tuple[str, str]]
) -> Response:
    """Render the auto-submitting form that POSTs the response to the RP.

    The page submits itself with a nonce'd script and shows a Continue button
    when scripts do not run. The CSP ``form-action`` is widened to the
    redirect_uri's origin (the same rule the consent form uses), and the page
    is never cached because it carries a live authorization code.
    """
    request.state.csp_form_action_url = _form_action_origin(redirect_uri)
    response = templates.TemplateResponse(
        request,
        "oauth2_form_post.html",
        {
            "redirect_uri": redirect_uri,
            "fields": pairs,
            "csp_nonce": get_csp_nonce(request),
        },
    )
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return response


def _request_object_refused(
    request: Request,
    client: dict,
    params: AuthorizeParams,
    exc: ValidationError,
    *,
    title: str = "Invalid request object",
) -> Response:
    """Answer a request object, or a pushed request, that could not be used.

    The error goes to the query ``redirect_uri`` when it is registered (the
    one in the object cannot be trusted); otherwise the error page renders.
    """
    if not params.redirect_uri or params.redirect_uri not in (client["redirect_uris"] or []):
        return _error_page(request, title, exc.message)
    hints = _request_object_hints(params.request_object) if params.request_object else {}
    response_mode = params.response_mode or hints.get("response_mode", DEFAULT_RESPONSE_MODE)
    if response_mode not in SUPPORTED_RESPONSE_MODES:
        response_mode = DEFAULT_RESPONSE_MODE
    return _RpResponse(
        request, params.redirect_uri, params.state or hints.get("state"), response_mode
    ).error(exc.code, exc.message)


def _request_object_hints(request_object: str) -> dict[str, str]:
    """Read ``response_mode`` and ``state`` from a refused request object.

    An RP may carry ``response_mode`` and ``state`` only inside its request
    object (OpenID Connect Core 1.0, section 6.1), and it then waits for the
    answer in that mode. When the object is refused, the payload is decoded
    without verification, and only these two values are used, only to shape
    the refusal sent to the already verified redirect_uri: the mode must be a
    supported one, and ``state`` is echoed exactly as an RP could have sent it
    in the query. Anything unreadable (a JWE, bad base64, non-JSON) yields no
    hints.
    """
    segments = request_object.split(".")
    if len(segments) != 3:
        return {}
    try:
        padded = segments[1] + "=" * (-len(segments[1]) % 4)
        claims = json.loads(base64.urlsafe_b64decode(padded))
    except ValueError, binascii.Error:
        return {}
    if not isinstance(claims, dict):
        return {}
    hints: dict[str, str] = {}
    mode = claims.get("response_mode")
    if isinstance(mode, str) and mode in SUPPORTED_RESPONSE_MODES:
        hints["response_mode"] = mode
    state = claims.get("state")
    if isinstance(state, str) and 0 < len(state) <= _MAX_STATE_LENGTH:
        hints["state"] = state
    return hints


def _parameter_error(params: AuthorizeParams) -> tuple[str, str] | None:
    """The first problem with the parameters checked after ``redirect_uri``
    and ``response_mode``, as ``(error, error_description)``; ``None`` when
    there is none. Shared by the authorization and PAR endpoints."""
    if not params.response_type:
        return "invalid_request", "The response_type parameter is required."
    if params.response_type not in SUPPORTED_RESPONSE_TYPES:
        return "unsupported_response_type", "Only response_type=code is supported."
    if params.code_challenge and params.code_challenge_method not in ("S256", "plain"):
        return "invalid_request", "Invalid code_challenge_method. Must be S256 or plain."
    prompts = set(params.prompt.split()) if params.prompt else set()
    if "none" in prompts and len(prompts) > 1:
        return "invalid_request", "prompt=none cannot be combined with other prompt values."
    if params.max_age is not None and _parse_max_age(params.max_age) is None:
        return "invalid_request", "max_age must be a non-negative integer."
    return None


def _parse_max_age(raw: str | None) -> int | None:
    """Parse ``max_age`` as a non-negative integer; ``None`` when absent or invalid."""
    if raw is None:
        return None
    text = raw.strip()
    if not text.isdigit():
        return None
    return int(text)


def _max_age_exceeded(session: dict, max_age: int) -> bool:
    """True when the session's authentication is older than ``max_age`` seconds.

    ``max_age=0`` always demands a fresh login. A session without a recorded
    authentication time cannot prove its age and is treated as exceeded.
    """
    if max_age == 0:
        return True
    session_start = session.get("session_start")
    if not isinstance(session_start, int | float):
        return True
    return (time.time() - session_start) > max_age


def _login_path(login_hint: str | None) -> str:
    """The same-origin login path ``_login_redirect`` sends the user to."""
    if login_hint and login_hint.strip():
        return "/login?" + urlencode({"prefill_email": login_hint.strip()})
    return "/login"


def _login_redirect(login_hint: str | None) -> RedirectResponse:
    """Send the user to the login page, pre-filling the email step from
    ``login_hint`` when the RP supplied one. The hint is only ever a form
    prefill; routing decisions are made from what the user submits."""
    path = _login_path(login_hint)
    if path != "/login":
        return safe_redirect(path)
    return RedirectResponse(url="/login", status_code=303)


def _reauthenticate_page(
    request: Request,
    tenant_id: str,
    user: dict,
    client: dict,
    params: AuthorizeParams,
    rp: _RpResponse,
    reason: str,
    *,
    pushed: bool,
) -> Response:
    """Ask the user to confirm a forced re-authentication.

    The authorization request arrives cross-site (a plain GET from any page),
    so it must not end the session by itself: that would let any website sign
    a user out of WeftID and every downstream app with one link. The request
    is stashed (re-auth demands stripped) and the user confirms on a page
    whose CSRF-protected form posts to ``/oauth2/authorize/reauthenticate``,
    which ends the session. Cancelling answers the RP with ``access_denied``.
    """
    request_id = secrets.token_urlsafe(32)
    request.session[PENDING_REAUTH_KEY] = {
        "id": request_id,
        "client_id": client["client_id"],
        "redirect_uri": rp.redirect_uri,
        "state": rp.state,
        "response_mode": rp.response_mode,
        "trigger": reason,
        "resume_path": _pending_authorize_path(
            tenant_id, client, params, pushed=pushed, strip_reauth=True
        ),
        "created_at": time.time(),
    }
    # Cancelling redirects (or form-posts) to the registered redirect_uri.
    request.state.csp_form_action_url = _form_action_origin(rp.redirect_uri)
    return templates.TemplateResponse(
        request,
        "oauth2_reauthenticate.html",
        {
            "client": client,
            "user": with_primary_email(user),
            "reauth_request_id": request_id,
            "nav": {},
            "csrf_token": make_csrf_token_func(request),
            "csp_nonce": get_csp_nonce(request),
        },
    )


@router.post("/authorize/reauthenticate")
def authorize_reauthenticate(
    request: Request,
    tenant_id: Annotated[str, Depends(get_tenant_id_from_request)],
    user: Annotated[dict, Depends(require_current_user)],
    reauth_request_id: Annotated[str, Form(max_length=50)],
    action: Annotated[str, Form(max_length=20)],
):
    """
    Confirm or cancel a forced re-authentication (same-origin, CSRF-protected).

    Form Data:
        reauth_request_id: Server-generated ID of the stashed request
        action: "continue" (end the session and sign in again) or "cancel"
            (return ``access_denied`` to the application)
    """
    stored = request.session.pop(PENDING_REAUTH_KEY, None)
    if (
        not isinstance(stored, dict)
        or not secrets.compare_digest(
            str(stored.get("id", "")).encode(), reauth_request_id.encode()
        )
        or time.time() - stored.get("created_at", 0) > AUTH_REQUEST_MAX_AGE_SECONDS
    ):
        return _error_page(
            request, "Request expired", "This sign-in request has expired. Please start over."
        )

    client = oauth2_service.get_client_by_client_id(tenant_id, stored["client_id"])
    if (
        not client
        or client["client_type"] != "normal"
        or not client.get("is_active", True)
        or stored["redirect_uri"] not in (client["redirect_uris"] or [])
    ):
        return _error_page(
            request, "Unauthorized client", "This client is not authorized for this flow."
        )
    rp = _RpResponse(request, stored["redirect_uri"], stored["state"], stored["response_mode"])

    if action == "cancel":
        return rp.error("access_denied", "The user declined to sign in again.")
    if action != "continue":
        return rp.error("invalid_request", "The action must be continue or cancel.")
    return _reauthenticate(
        request, tenant_id, user, client, stored["resume_path"], stored["trigger"]
    )


def _reauthenticate(
    request: Request,
    tenant_id: str,
    user: dict,
    client: dict,
    resume_path: str,
    reason: str,
) -> Response:
    """End the session so the user signs in again, then resume the request.

    Only reached from the confirmation form. The current session is terminated
    (audited as ``user_signed_out`` with reason ``reauthentication``) and the
    request is stashed with its re-auth demands stripped, so the request
    resumed after login does not demand yet another login. The full local
    flow (password, then MFA per tenant policy) applies; forced
    re-authentication is not propagated to upstream IdPs.

    Other relying parties that received ID tokens in the ended session are
    told by front channel (an intermediate page loads their logout iframes on
    the way to the login page) and back channel (logout tokens queued for the
    worker). The requesting client is not: it is mid-login and its logout
    handler would clear the state it keeps for this request.
    """
    oidc_end = end_oidc_session_quietly(request, tenant_id, exclude_client_uuid=str(client["id"]))
    frontchannel_logout_urls = oidc_end.frontchannel_logout_urls
    log_event(
        tenant_id=tenant_id,
        actor_user_id=str(user["id"]),
        artifact_type="user",
        artifact_id=str(user["id"]),
        event_type="user_signed_out",
        metadata={
            "reason": "reauthentication",
            "trigger": reason,
            "client_id": client["client_id"],
            "frontchannel_logout_count": len(frontchannel_logout_urls),
            "backchannel_logout_count": oidc_end.backchannel_logout_count,
            "refresh_tokens_revoked": oidc_end.refresh_tokens_revoked,
        },
        request_metadata=extract_request_metadata(request),
    )
    request.session.clear()
    request.session[PENDING_OAUTH2_AUTHORIZE_KEY] = resume_path
    if frontchannel_logout_urls:
        return frontchannel_logout_response(
            request, frontchannel_logout_urls, _login_path(user.get("email"))
        )
    return _login_redirect(user.get("email"))


def _issue_code(
    rp: _RpResponse,
    tenant_id: str,
    *,
    client: dict,
    user: dict,
    code_challenge: str | None,
    code_challenge_method: str | None,
    scope: str | None,
    nonce: str | None,
) -> Response:
    """Create an authorization code and deliver it to the RP."""
    # Record the user's authentication time for the OIDC `auth_time` claim.
    # Prefer the session login timestamp (when they actually authenticated);
    # fall back to the code-issuance time when it is unavailable.
    session_start = rp.request.session.get("session_start")
    auth_time = datetime.fromtimestamp(session_start, UTC) if session_start else datetime.now(UTC)

    code = oauth2_service.create_authorization_code(
        tenant_id=tenant_id,
        client_id=client["id"],
        user_id=user["id"],
        redirect_uri=rp.redirect_uri,
        code_challenge=code_challenge,
        code_challenge_method=code_challenge_method,
        scope=scope,
        nonce=nonce,
        auth_time=auth_time,
        sid=ensure_session_id(rp.request.session),
    )
    return rp.deliver([("code", code)])


def _pending_authorize_path(
    tenant_id: str,
    client: dict,
    params: AuthorizeParams,
    *,
    pushed: bool,
    strip_reauth: bool = False,
) -> str:
    """Rebuild this authorize request as a same-origin path for the login stash.

    The parameters are re-encoded rather than copied from the URL: the request
    may have arrived by POST, and RPs commonly send ``redirect_uri=https://...``
    unescaped in a GET, where a literal ``://`` anywhere in the target is
    (rightly) rejected by the redirect validator as a scheme. Percent-encoding
    the values keeps the parameters byte-for-byte identical once the resumed
    request decodes them again.

    A request that arrived as a pushed authorization request (RFC 9126) is
    stored again for the length of the login window and resumed by its new
    ``request_uri``, so its parameters stay out of the URL and a client that
    requires PAR is not refused on the way back.
    """
    pairs = params.as_query(strip_reauth=strip_reauth)
    if pushed:
        request_uri = oauth2_par_service.store_for_resume(
            tenant_id, client, dict(pairs), AUTH_REQUEST_MAX_AGE_SECONDS
        )
        pairs = [("client_id", client["client_id"]), ("request_uri", request_uri)]
    query = urlencode(pairs)
    return f"/oauth2/authorize?{query}" if query else "/oauth2/authorize"


def _form_action_origin(redirect_uri: str) -> str | None:
    """Return ``scheme://host[:port]`` of a registered redirect_uri for CSP,
    or None when the URI has no plain origin (the policy is then not widened)."""
    return csp_origin(redirect_uri)


# ============================================================================
# Consent Decision (POST /oauth2/authorize/decision)
# ============================================================================


@router.post("/authorize/decision")
def authorize_grant(
    request: Request,
    tenant_id: Annotated[str, Depends(get_tenant_id_from_request)],
    user: Annotated[dict, Depends(require_current_user)],
    auth_request_id: Annotated[str, Form(max_length=50)],
    action: Annotated[str, Form(max_length=20)],
):
    """
    Consent decision endpoint - handle allow/deny from the consent page.

    User submits form to allow or deny authorization. The auth_request_id
    references a stored authorization request from the session, preventing
    parameter tampering and providing one-time-use semantics. This is a
    same-origin form POST protected by CSRF, distinct from the authorization
    endpoint's own POST binding (``/oauth2/authorize``).

    Form Data:
        auth_request_id: Server-generated ID referencing stored auth request
        action: "allow" or "deny"
    """
    # Retrieve stored authorization request from session. Copy and reassign
    # so SessionMiddleware sees the change (nested mutations do not mark the
    # session modified in starlette 1.0+).
    auth_requests = dict(request.session.get("oauth2_auth_requests") or {})
    stored_request = auth_requests.get(auth_request_id)

    if not stored_request:
        # Invalid or missing auth request - show error page
        return _error_page(
            request, "Invalid request", "Authorization request not found or already used."
        )

    # Extract stored parameters
    client_id = stored_request["client_id"]
    redirect_uri = stored_request["redirect_uri"]
    state = stored_request["state"]
    code_challenge = stored_request["code_challenge"]
    code_challenge_method = stored_request["code_challenge_method"]
    scope = stored_request.get("scope")
    nonce = stored_request.get("nonce")
    created_at = stored_request["created_at"]
    rp = _RpResponse(
        request, redirect_uri, state, stored_request.get("response_mode") or DEFAULT_RESPONSE_MODE
    )

    # Delete from session immediately (one-time use). Reassign so the
    # session is marked modified and the cookie is rewritten.
    del auth_requests[auth_request_id]
    request.session["oauth2_auth_requests"] = auth_requests

    # Validate request hasn't expired
    if time.time() - created_at > AUTH_REQUEST_MAX_AGE_SECONDS:
        return _error_page(
            request, "Request expired", "Authorization request has expired. Please start over."
        )

    # Get client
    client = oauth2_service.get_client_by_client_id(tenant_id, client_id)

    if not client or client["client_type"] != "normal" or not client.get("is_active", True):
        # Invalid, wrong-type, or deactivated client: redirect with error and
        # issue no authorization code (defense in depth alongside the GET check).
        return rp.error("unauthorized_client", "This client is not authorized.")

    # Verify redirect_uri matches (defense in depth - should always match since we stored it)
    if redirect_uri not in (client["redirect_uris"] or []):
        return _error_page(
            request, "Invalid redirect_uri", "The redirect_uri does not match registered URIs."
        )

    # Handle denial
    if action == "deny":
        return rp.error("access_denied", "The user denied the request.")

    # Handle approval - create authorization code
    if action == "allow":
        # Defense in depth: re-check group-based access for OIDC-enabled clients
        # at grant time (the GET check gated the consent page, but membership
        # could have changed since). Plain OAuth2 clients are never gated. A
        # denial here redirects with the standard OAuth2 access_denied error so
        # no code is issued.
        if client.get("oidc_enabled") and not oidc_service.user_can_access_client(
            tenant_id=tenant_id,
            user_id=user["id"],
            client_uuid=str(client["id"]),
            client_id=client["client_id"],
            client_name=client.get("name"),
        ):
            return rp.error("access_denied", "The user does not have access.")

        # Remember the consent (create or widen the persisted grant) so the
        # next request from this client is answered without the page.
        oidc_service.record_consent(tenant_id, client, user["id"], parse_scope(scope))

        return _issue_code(
            rp,
            tenant_id,
            client=client,
            user=user,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
            scope=scope,
            nonce=nonce,
        )

    # Invalid action
    return rp.error("invalid_request", "The action must be allow or deny.")


# ============================================================================
# Token Endpoint (POST /oauth2/token)
# ============================================================================


# Upper bound for a Basic-auth client_id / client_secret, matching the form
# fields' max_length so both methods enforce the same limit.
_CLIENT_CREDENTIAL_MAX_LENGTH = 255

# Upper bound for a private_key_jwt client assertion (a compact JWS; a few
# hundred bytes for RS256, more with an x5c header).
_CLIENT_ASSERTION_MAX_LENGTH = 8192


def _resolve_client_credentials(
    request: Request,
    form_client_id: str | None,
    form_client_secret: str | None,
) -> tuple[str, str] | None:
    """Resolve the token-endpoint client credentials from the request.

    Supports both client authentication methods for confidential clients:

    - ``client_secret_basic``: ``Authorization: Basic base64(id:secret)``,
      with ``id`` and ``secret`` form-urlencoded per RFC 6749 section 2.3.1.
      This is the method the spec says servers MUST support and the OIDC
      discovery default when ``token_endpoint_auth_methods_supported`` is
      omitted.
    - ``client_secret_post``: ``client_id`` + ``client_secret`` form fields.

    Returns ``(client_id, client_secret)``, or ``None`` when no usable
    credentials were supplied. A request carrying BOTH a Basic header and
    form credentials is rejected (RFC 6749 section 2.3: a client must not
    use more than one authentication method per request), as is a malformed
    or over-long Basic header.
    """
    authorization = request.headers.get("authorization", "")
    scheme, _, encoded = authorization.partition(" ")
    has_basic = scheme.lower() == "basic" and bool(encoded.strip())
    has_form = bool(form_client_id) or bool(form_client_secret)

    if has_basic and has_form:
        return None

    if has_basic:
        try:
            decoded = base64.b64decode(encoded.strip(), validate=True).decode("utf-8")
        except binascii.Error, UnicodeDecodeError, ValueError:
            return None
        raw_id, sep, raw_secret = decoded.partition(":")
        if not sep:
            return None
        basic_id = unquote(raw_id)
        basic_secret = unquote(raw_secret)
        if not basic_id or not basic_secret:
            return None
        if (
            len(basic_id) > _CLIENT_CREDENTIAL_MAX_LENGTH
            or len(basic_secret) > _CLIENT_CREDENTIAL_MAX_LENGTH
        ):
            return None
        return basic_id, basic_secret

    if form_client_id and form_client_secret:
        return form_client_id, form_client_secret

    return None


# Token responses and errors must never be cached (RFC 6749 section 5.1).
_TOKEN_RESPONSE_HEADERS = {"Cache-Control": "no-store", "Pragma": "no-cache"}


def _token_error(error: str, error_description: str, *, status_code: int = 400) -> JSONResponse:
    """Build an RFC 6749 section 5.2 token error: top-level ``error`` and
    ``error_description``, never FastAPI's ``{"detail": ...}`` envelope.

    ``invalid_client`` is always a 401 with a ``WWW-Authenticate: Basic``
    challenge (required when the client authenticated with the Authorization
    header, permitted otherwise).
    """
    headers = dict(_TOKEN_RESPONSE_HEADERS)
    if error == "invalid_client":
        status_code = 401
        headers["WWW-Authenticate"] = 'Basic realm="oauth2"'
    return JSONResponse(
        {"error": error, "error_description": error_description},
        status_code=status_code,
        headers=headers,
    )


def _token_success(body: TokenResponse) -> JSONResponse:
    """Serialise a token response with absent fields omitted (never ``null``)
    and the no-store cache headers."""
    return JSONResponse(body.model_dump(exclude_none=True), headers=_TOKEN_RESPONSE_HEADERS)


def _assertion_audiences(request: Request) -> list[str]:
    """The ``aud`` values a client assertion may name at this endpoint: the
    issuer (RFC 7523bis), the token endpoint (OpenID Connect Core 1.0 section
    9), or the endpoint actually called."""
    issuer = tenant_base_url(request).rstrip("/")
    return list(dict.fromkeys([issuer, f"{issuer}/oauth2/token", f"{issuer}{request.url.path}"]))


def _authenticate_client(
    request: Request,
    tenant_id: str,
    form_client_id: str | None,
    form_client_secret: str | None,
    *,
    client_assertion_type: str | None = None,
    client_assertion: str | None = None,
    allow_public: bool = False,
) -> dict | JSONResponse:
    """Authenticate the calling client (token, device authorization,
    introspection, and revocation endpoints). Returns the active client
    record, or the ``invalid_client`` error response to send.

    Exactly one method per request (RFC 6749 section 2.3):

    - ``private_key_jwt``: ``client_assertion_type`` +
      ``client_assertion`` (RFC 7523), with no secret and no Authorization
      header; ``client_id`` is optional and must match the assertion.
    - ``client_secret_basic`` / ``client_secret_post`` for a client that
      authenticates with a secret.
    - With ``allow_public``, a public client (``none``) identifies itself by
      the ``client_id`` form field alone: no secret and no Authorization
      header (RFC 6749 sections 2.1 and 3.2.1).

    A client can authenticate only with its own method, so a secret never
    opens a ``private_key_jwt`` client and an assertion never opens a client
    that uses a secret.

    After ``CLIENT_AUTH_FAILURE_RATE_LIMIT`` failed secret authentications
    from one address within a minute, further secret authentications from it
    are answered ``429`` with ``Retry-After`` without checking the secret.
    """
    if client_assertion_type is not None or client_assertion is not None:
        if (
            form_client_secret
            or request.headers.get("authorization")
            or client_assertion_type != oauth2_client_auth_service.CLIENT_ASSERTION_TYPE
            or not client_assertion
        ):
            return _token_error("invalid_client", "Client authentication failed")
        try:
            return oauth2_client_auth_service.authenticate_client_assertion(
                tenant_id,
                assertion=client_assertion,
                client_id=form_client_id,
                audiences=_assertion_audiences(request),
            )
        except UnauthorizedError:
            return _token_error("invalid_client", "Client authentication failed")

    if (
        allow_public
        and form_client_id
        and not form_client_secret
        and not request.headers.get("authorization")
    ):
        public_client = oauth2_service.get_client_by_client_id(tenant_id, form_client_id)
        if not public_client or not public_client.get("is_public"):
            return _token_error("invalid_client", "Client authentication failed")
        if not public_client.get("is_active", True):
            return _token_error("invalid_client", "Client is deactivated")
        return public_client

    credentials = _resolve_client_credentials(request, form_client_id, form_client_secret)
    if credentials is None:
        return _token_error("invalid_client", "Client authentication failed")
    client_id, client_secret = credentials

    remote_ip = extract_remote_address(request) or "unknown"
    failures, _ = ratelimit.check(
        _CLIENT_AUTH_FAILURE_KEY,
        limit=CLIENT_AUTH_FAILURE_RATE_LIMIT,
        tenant_id=tenant_id,
        ip=remote_ip,
    )
    if failures >= CLIENT_AUTH_FAILURE_RATE_LIMIT:
        response = _token_error(
            "too_many_requests", "Too many requests. Please try again later.", status_code=429
        )
        response.headers["Retry-After"] = str(MINUTE)
        return response

    client = oauth2_service.get_client_by_client_id(tenant_id, client_id)
    if (
        not client
        or client.get("is_public")
        or client.get("client_auth_method") == oauth2_client_auth_service.PRIVATE_KEY_JWT
        or not oauth2.verify_token_hash(client_secret, client["client_secret_hash"])
    ):
        error = _token_error("invalid_client", "Client authentication failed")
    elif not client.get("is_active", True):
        error = _token_error("invalid_client", "Client is deactivated")
    else:
        return client
    ratelimit.log(
        _CLIENT_AUTH_FAILURE_KEY,
        limit=CLIENT_AUTH_FAILURE_RATE_LIMIT,
        timespan=MINUTE,
        tenant_id=tenant_id,
        ip=remote_ip,
    )
    return error


# Endpoints whose form validation failures are reported as RFC 6749 errors.
_CLIENT_AUTHENTICATED_PATHS = frozenset(
    {
        "/oauth2/token",
        "/oauth2/introspect",
        "/oauth2/revoke",
        "/oauth2/device_authorization",
        "/oauth2/par",
    }
)


async def token_request_validation_handler(
    request: Request, exc: RequestValidationError
) -> Response:
    """Report form validation failures at the token, introspection,
    revocation, device authorization, and PAR endpoints as RFC 6749
    ``invalid_request`` (a missing required parameter, an over-long one)
    instead of FastAPI's 422. Every other path keeps the default handler."""
    if request.url.path in _CLIENT_AUTHENTICATED_PATHS:
        return _token_error("invalid_request", "The request is malformed.")
    return await request_validation_exception_handler(request, exc)


# error_description for each device-grant poll outcome that is not a success.
_DEVICE_POLL_DESCRIPTIONS = {
    oauth2_device_service.AUTHORIZATION_PENDING: "The user has not yet approved the request",
    oauth2_device_service.SLOW_DOWN: "Polling too fast; wait longer between requests",
    oauth2_device_service.EXPIRED_TOKEN: "The device code has expired",
    oauth2_device_service.ACCESS_DENIED: "The user denied the request",
    oauth2_device_service.INVALID_GRANT: "Invalid or expired device code",
}


def _issue_user_tokens(
    request: Request,
    tenant_id: str,
    client: dict,
    *,
    user_id: str,
    scope: str | None,
    grant_id: str,
    nonce: str | None,
    auth_time: datetime | None,
    sid: str | None,
) -> JSONResponse:
    """Issue the refresh token, access token, and (for OIDC) ID token of a
    user grant: an authorization code or an approved device code.

    An ID token is issued only when the client has opted into OIDC AND the
    granted scope carries ``openid``. Plain OAuth2 clients are unaffected. The
    refresh token carries the granted scope so the refresh_token grant can mint
    access tokens with the same scope; with an ID token and a ``sid`` it is
    also tied to that session, so ending the session revokes it.
    """
    scopes = parse_scope(scope)
    issue_id_token = bool(client.get("oidc_enabled")) and SCOPE_OPENID in scopes

    refresh_token_str, refresh_token_id = oauth2_service.create_refresh_token(
        tenant_id=tenant_id,
        client_id=client["id"],
        user_id=user_id,
        scope=scope,
        grant_id=grant_id,
        sid=sid if issue_id_token else None,
    )

    # Access token carries the granted scope for downstream userinfo.
    access_token_str = oauth2_service.create_access_token(
        tenant_id=tenant_id,
        client_id=client["id"],
        user_id=user_id,
        parent_token_id=refresh_token_id,
        scope=scope,
        grant_id=grant_id,
    )

    id_token_str: str | None = None
    if issue_id_token:
        id_token_str = oidc_service.issue_id_token(
            tenant_id=tenant_id,
            issuer=tenant_base_url(request),
            client_uuid=str(client["id"]),
            client_id=client["client_id"],
            user_id=user_id,
            scopes=scopes,
            nonce=nonce,
            auth_time=auth_time,
            sid=sid,
            subject=oidc_service.subject_for(client, user_id),
        )

    return _token_success(
        TokenResponse(
            access_token=access_token_str,
            token_type="Bearer",
            expires_in=int(oauth2.ACCESS_TOKEN_EXPIRY.total_seconds()),
            refresh_token=refresh_token_str,
            id_token=id_token_str,
        )
    )


@router.post("/token", response_model=TokenResponse, responses={400: {"model": TokenErrorResponse}})
def token_endpoint(
    request: Request,
    tenant_id: Annotated[str, Depends(get_tenant_id_from_request)],
    grant_type: Annotated[str, Form(max_length=50)],
    client_id: Annotated[str | None, Form(max_length=255)] = None,
    client_secret: Annotated[str | None, Form(max_length=255)] = None,
    client_assertion_type: Annotated[str | None, Form(max_length=255)] = None,
    client_assertion: Annotated[str | None, Form(max_length=_CLIENT_ASSERTION_MAX_LENGTH)] = None,
    code: Annotated[str | None, Form(max_length=255)] = None,
    redirect_uri: Annotated[str | None, Form(max_length=2048)] = None,
    code_verifier: Annotated[str | None, Form(max_length=255)] = None,
    refresh_token: Annotated[str | None, Form(max_length=255)] = None,
    device_code: Annotated[str | None, Form(max_length=255)] = None,
) -> Response:
    """
    OAuth2 token endpoint - exchange authorization code or refresh token for access token.

    Supports four grant types:
    1. authorization_code - Exchange auth code for access + refresh tokens
       (+ ID token for OIDC). Redeeming a code twice fails with invalid_grant
       and revokes every token already issued from it.
    2. refresh_token - Exchange a refresh token for a new access token and a
       new refresh token (rotation: the presented refresh token stops working;
       the grant's original expiry is kept)
    3. client_credentials - Get access token using client credentials (B2B)
    4. urn:ietf:params:oauth:grant-type:device_code - Poll for the tokens of a
       device authorization request (RFC 8628). Until the user decides, the
       answer is ``authorization_pending`` (or ``slow_down`` when polled faster
       than the interval, which then grows by 5 seconds); afterwards
       ``access_denied``, ``expired_token``, or the tokens (once). Requires a
       normal client with the device grant enabled.

    Client authentication (RFC 6749 section 2.3.1): HTTP Basic
    (``client_secret_basic``, the Authorization header), the ``client_id`` +
    ``client_secret`` form fields (``client_secret_post``), or, for a client
    set to ``private_key_jwt``, a signed JWT in ``client_assertion`` (RFC 7523;
    ``iss`` and ``sub`` the client_id, ``aud`` the issuer or this endpoint, a
    unique ``jti``, ``exp`` at most an hour away). Exactly one method must be
    used per request, and it must be the client's own. A public client
    (``none``) sends ``client_id`` alone and may use only the device_code and
    refresh_token grants (``unauthorized_client`` for authorization_code).

    Responses carry ``Cache-Control: no-store`` and ``Pragma: no-cache``.
    Errors are RFC 6749 section 5.2 JSON objects with top-level ``error`` and
    ``error_description``: HTTP 400, or 401 with ``WWW-Authenticate: Basic``
    for ``invalid_client``. Absent fields (``refresh_token``, ``id_token``)
    are omitted, never null.

    Form Data:
        grant_type: "authorization_code", "refresh_token", "client_credentials", or
            "urn:ietf:params:oauth:grant-type:device_code"
        client_id: OAuth2 client ID (client_secret_post or a public client; omit
            when using Basic)
        client_secret: OAuth2 client secret (client_secret_post; omit when using Basic
            and for a public client)
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
            (private_key_jwt only)
        client_assertion: The signed client assertion JWT (private_key_jwt only)
        code: Authorization code (for authorization_code grant)
        redirect_uri: Redirect URI (for authorization_code grant, must match)
        code_verifier: PKCE code verifier (if PKCE was used)
        refresh_token: Refresh token (for refresh_token grant)
        device_code: Device code (for the device_code grant)
    """
    client = _authenticate_client(
        request,
        tenant_id,
        client_id,
        client_secret,
        client_assertion_type=client_assertion_type,
        client_assertion=client_assertion,
        allow_public=True,
    )
    if isinstance(client, JSONResponse):
        return client

    # ========================================================================
    # Grant Type: authorization_code
    # ========================================================================
    if grant_type == "authorization_code":
        # A public client uses the device grant only (it has no redirect URIs).
        if client["client_type"] != "normal" or client.get("is_public"):
            return _token_error(
                "unauthorized_client", "Client is not authorized for this grant type"
            )

        if not code or not redirect_uri:
            return _token_error(
                "invalid_request", "Missing required parameter: code or redirect_uri"
            )

        # Validate and consume the code. A second redemption returns None here
        # after revoking everything issued from the first one.
        code_data = oauth2_service.validate_and_consume_code(
            tenant_id=tenant_id,
            code=code,
            client_id=client["id"],
            redirect_uri=redirect_uri,
            code_verifier=code_verifier,
        )
        if not code_data:
            return _token_error("invalid_grant", "Invalid or expired authorization code")

        return _issue_user_tokens(
            request,
            tenant_id,
            client,
            user_id=code_data["user_id"],
            scope=code_data.get("scope"),
            grant_id=code_data["id"],
            nonce=code_data.get("nonce"),
            auth_time=code_data.get("auth_time"),
            sid=code_data.get("sid"),
        )

    # ========================================================================
    # Grant Type: refresh_token
    # ========================================================================
    elif grant_type == "refresh_token":
        if not refresh_token:
            return _token_error("invalid_request", "Missing required parameter: refresh_token")

        # The lookup is bound to the authenticating client, so a refresh token
        # issued to another client is simply not found (invalid_grant).
        token_data = oauth2_service.validate_refresh_token(
            tenant_id=tenant_id,
            token=refresh_token,
            client_id=client["id"],
        )
        if not token_data:
            return _token_error("invalid_grant", "Invalid or expired refresh token")

        # Re-check group-based access before minting a fresh access token. Access
        # is enforced only at authorize time, so without this a user whose grant
        # was revoked (removed from the assigned group, or the client switched off
        # available_to_all) could keep exchanging their refresh token for new
        # access tokens for the full 30-day refresh window. Plain OAuth2 clients
        # are never gated. Bounds exposure to the 1-hour access-token lifetime;
        # revocation on grant withdrawal (services.oidc.clients) closes the gap.
        if client.get("oidc_enabled") and not oidc_service.user_can_access_client(
            tenant_id=tenant_id,
            user_id=str(token_data["user_id"]),
            client_uuid=str(client["id"]),
            client_id=client["client_id"],
            client_name=client.get("name"),
        ):
            return _token_error("invalid_grant", "Access has been revoked")

        # Rotate: the presented refresh token is replaced (same scope, grant,
        # and absolute expiry). A concurrent refresh with the same token loses.
        rotated = oauth2_service.rotate_refresh_token(tenant_id, client["id"], token_data)
        if rotated is None:
            return _token_error("invalid_grant", "Invalid or expired refresh token")
        new_refresh_token, new_refresh_token_id = rotated

        # New access token, linked to the new refresh token and carrying the
        # scope granted at authorization so userinfo keeps returning the same
        # claims across refreshes.
        access_token_str = oauth2_service.create_access_token(
            tenant_id=tenant_id,
            client_id=client["id"],
            user_id=token_data["user_id"],
            parent_token_id=new_refresh_token_id,
            scope=token_data.get("scope"),
            grant_id=str(token_data["grant_id"]) if token_data.get("grant_id") else None,
        )

        return _token_success(
            TokenResponse(
                access_token=access_token_str,
                token_type="Bearer",
                expires_in=int(oauth2.ACCESS_TOKEN_EXPIRY.total_seconds()),
                refresh_token=new_refresh_token,
            )
        )

    # ========================================================================
    # Grant Type: client_credentials
    # ========================================================================
    elif grant_type == "client_credentials":
        if client["client_type"] != "b2b":
            return _token_error(
                "unauthorized_client", "Client is not authorized for this grant type"
            )

        service_user_id = client["service_user_id"]
        if not service_user_id:
            return _token_error(
                "server_error",
                "Client configuration error: missing service user",
                status_code=500,
            )

        # Create access token (24h expiry, no refresh token)
        access_token_str = oauth2_service.create_access_token(
            tenant_id=tenant_id,
            client_id=client["id"],
            user_id=service_user_id,
            is_client_credentials=True,
        )

        return _token_success(
            TokenResponse(
                access_token=access_token_str,
                token_type="Bearer",
                expires_in=int(oauth2.CLIENT_CREDENTIALS_TOKEN_EXPIRY.total_seconds()),
            )
        )

    # ========================================================================
    # Grant Type: device_code (RFC 8628)
    # ========================================================================
    elif grant_type == DEVICE_CODE_GRANT_TYPE:
        if not oauth2_device_service.client_can_use_device_grant(client):
            return _token_error(
                "unauthorized_client", "Client is not authorized for this grant type"
            )
        if not device_code:
            return _token_error("invalid_request", "Missing required parameter: device_code")

        result = oauth2_device_service.poll(tenant_id, client, device_code)
        if result.outcome != oauth2_device_service.APPROVED or result.row is None:
            return _token_error(result.outcome, _DEVICE_POLL_DESCRIPTIONS[result.outcome])
        row = result.row

        # Access is re-checked at redemption, as at the refresh grant: group
        # membership may have changed since the user approved.
        if client.get("oidc_enabled") and not oidc_service.user_can_access_client(
            tenant_id=tenant_id,
            user_id=str(row["user_id"]),
            client_uuid=str(client["id"]),
            client_id=client["client_id"],
            client_name=client.get("name"),
        ):
            return _token_error("access_denied", "The user does not have access")

        redeemed = oauth2_device_service.redeem(tenant_id, client, row)
        if redeemed is None:
            return _token_error("invalid_grant", "Invalid or expired device code")

        # Not tied to the approving browser session (no sid): the device
        # signed in, not the browser (see services.oauth2_device).
        return _issue_user_tokens(
            request,
            tenant_id,
            client,
            user_id=redeemed["user_id"],
            scope=redeemed["scope"],
            grant_id=redeemed["id"],
            nonce=None,
            auth_time=redeemed["auth_time"],
            sid=None,
        )

    # ========================================================================
    # Unsupported grant type
    # ========================================================================
    return _token_error("unsupported_grant_type", f"Grant type '{grant_type}' is not supported")


# ============================================================================
# Device Authorization (POST /oauth2/device_authorization, RFC 8628)
# ============================================================================


@router.post(
    "/device_authorization",
    response_model=DeviceAuthorizationResponse,
    responses={400: {"model": TokenErrorResponse}},
)
def device_authorization_endpoint(
    request: Request,
    tenant_id: Annotated[str, Depends(get_tenant_id_from_request)],
    scope: Annotated[str | None, Form(max_length=500)] = None,
    client_id: Annotated[str | None, Form(max_length=255)] = None,
    client_secret: Annotated[str | None, Form(max_length=255)] = None,
    client_assertion_type: Annotated[str | None, Form(max_length=255)] = None,
    client_assertion: Annotated[str | None, Form(max_length=_CLIENT_ASSERTION_MAX_LENGTH)] = None,
) -> Response:
    """
    OAuth 2.0 Device Authorization endpoint (RFC 8628 section 3.1).

    A device without a usable browser starts a sign-in here. It shows the
    returned ``user_code`` and ``verification_uri`` to the user (or a QR code
    of ``verification_uri_complete``), then polls the token endpoint with
    ``grant_type=urn:ietf:params:oauth:grant-type:device_code`` and the
    ``device_code`` no more often than every ``interval`` seconds. The user
    signs in at the verification page, enters the code, and approves or denies.

    Requires a normal client with the device grant enabled
    (``unauthorized_client`` otherwise). Client authentication is the same as
    at the token endpoint: HTTP Basic (``client_secret_basic``), the
    ``client_id`` + ``client_secret`` form fields (``client_secret_post``), a
    ``client_assertion`` (``private_key_jwt``), or, for a public client
    (``none``), ``client_id`` alone.
    Errors are RFC 6749 section 5.2 JSON objects; responses are not cached.

    Form Data:
        scope: Space-separated scopes (optional; ``openid`` for an ID token)
        client_id: OAuth2 client ID (client_secret_post or a public client; omit
            when using Basic)
        client_secret: OAuth2 client secret (client_secret_post; omit when using Basic
            and for a public client)
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
            (private_key_jwt only)
        client_assertion: The signed client assertion JWT (private_key_jwt only)
    """
    try:
        ratelimit.prevent(
            "oauth2_device_authorization:tenant:{tenant_id}:ip:{ip}",
            limit=DEVICE_AUTHORIZATION_RATE_LIMIT,
            timespan=MINUTE,
            tenant_id=tenant_id,
            ip=extract_remote_address(request) or "unknown",
        )
    except RateLimitError as exc:
        response = _token_error("too_many_requests", exc.message, status_code=429)
        response.headers["Retry-After"] = str(exc.retry_after)
        return response

    client = _authenticate_client(
        request,
        tenant_id,
        client_id,
        client_secret,
        client_assertion_type=client_assertion_type,
        client_assertion=client_assertion,
        allow_public=True,
    )
    if isinstance(client, JSONResponse):
        return client

    try:
        started = oauth2_device_service.start_device_authorization(tenant_id, client, scope)
    except ForbiddenError:
        return _token_error(
            "unauthorized_client", "Client is not authorized for the device authorization grant"
        )

    verification_uri = f"{tenant_base_url(request)}/device"
    return JSONResponse(
        DeviceAuthorizationResponse(
            device_code=started.device_code,
            user_code=started.user_code,
            verification_uri=verification_uri,
            verification_uri_complete=(
                f"{verification_uri}?{urlencode({'user_code': started.user_code})}"
            ),
            expires_in=started.expires_in,
            interval=started.interval,
        ).model_dump(),
        headers=_TOKEN_RESPONSE_HEADERS,
    )


# ============================================================================
# Pushed Authorization Requests (POST /oauth2/par, RFC 9126)
# ============================================================================


@router.post(
    "/par",
    status_code=201,
    response_model=PushedAuthorizationResponse,
    responses={400: {"model": TokenErrorResponse}},
)
def pushed_authorization_request_endpoint(
    request: Request,
    tenant_id: Annotated[str, Depends(get_tenant_id_from_request)],
    client_id: Annotated[str | None, Form(max_length=255)] = None,
    client_secret: Annotated[str | None, Form(max_length=255)] = None,
    client_assertion_type: Annotated[str | None, Form(max_length=255)] = None,
    client_assertion: Annotated[str | None, Form(max_length=_CLIENT_ASSERTION_MAX_LENGTH)] = None,
    redirect_uri: Annotated[str | None, Form(max_length=2048)] = None,
    response_type: Annotated[str | None, Form(max_length=50)] = None,
    state: Annotated[str | None, Form(max_length=2048)] = None,
    scope: Annotated[str | None, Form(max_length=500)] = None,
    nonce: Annotated[str | None, Form(max_length=512)] = None,
    code_challenge: Annotated[str | None, Form(max_length=255)] = None,
    code_challenge_method: Annotated[str | None, Form(max_length=50)] = None,
    prompt: Annotated[str | None, Form(max_length=50)] = None,
    max_age: Annotated[str | None, Form(max_length=20)] = None,
    login_hint: Annotated[str | None, Form(max_length=320)] = None,
    id_token_hint: Annotated[str | None, Form(max_length=8192)] = None,
    request_object: Annotated[str | None, Form(alias="request", max_length=8192)] = None,
    request_uri: Annotated[str | None, Form(max_length=2048)] = None,
    response_mode: Annotated[str | None, Form(max_length=50)] = None,
    display: Annotated[str | None, Form(max_length=50)] = None,
    ui_locales: Annotated[str | None, Form(max_length=255)] = None,
    claims_locales: Annotated[str | None, Form(max_length=255)] = None,
    acr_values: Annotated[str | None, Form(max_length=255)] = None,
) -> Response:
    """
    Pushed Authorization Request endpoint (RFC 9126).

    A confidential client sends its authorization request parameters here
    instead of through the browser, and gets back a ``request_uri``. It then
    sends the browser to ``/oauth2/authorize`` with only ``client_id`` and that
    ``request_uri``; any other parameter in that request is ignored. The
    ``request_uri`` works once, for ``expires_in`` seconds, and only with the
    client that pushed it.

    Client authentication is the same as at the token endpoint: HTTP Basic
    (``client_secret_basic``), the ``client_id`` + ``client_secret`` form
    fields (``client_secret_post``), or a ``client_assertion``
    (``private_key_jwt``). Public clients and B2B clients cannot push
    (``invalid_client`` / ``unauthorized_client``).

    The parameters are checked as the authorization endpoint would check them
    and refused with an RFC 6749 section 5.2 JSON error (400): a missing or
    unregistered ``redirect_uri``, a missing or unsupported ``response_type``,
    an unsupported ``response_mode`` or ``code_challenge_method``, ``prompt=none``
    combined with another value, a malformed ``max_age``, or a ``request_uri``
    (``invalid_request``); a request object that cannot be verified
    (``invalid_request_object``). Responses are not cached.

    Form Data:
        client_id: OAuth2 client ID (client_secret_post; optional with Basic or
            private_key_jwt, and must then name the authenticating client)
        client_secret: OAuth2 client secret (client_secret_post only)
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
            (private_key_jwt only)
        client_assertion: The signed client assertion JWT (private_key_jwt only)
        redirect_uri: Registered redirect URI (required, exact match)
        response_type: Must be "code"
        state: Opaque value echoed back to the RP
        scope: Space-delimited scopes (e.g. "openid profile email")
        nonce: OIDC nonce, bound to the resulting ID token
        code_challenge: PKCE code challenge
        code_challenge_method: PKCE method (S256 or plain)
        prompt: none | login | consent | select_account (space-separated)
        max_age: Maximum authentication age in seconds
        login_hint: Pre-fills the email step of the login page
        id_token_hint: A WeftID-issued ID token identifying the expected user
        request: A signed request object carrying any of these parameters
            (as at the authorization endpoint; its values win)
        response_mode: query (default) or form_post
        display, ui_locales, claims_locales, acr_values: Accepted and ignored

    Returns:
        201 with ``request_uri`` (``urn:ietf:params:oauth:request_uri:...``)
        and ``expires_in`` (seconds)
    """
    client = _authenticate_client(
        request,
        tenant_id,
        client_id,
        client_secret,
        client_assertion_type=client_assertion_type,
        client_assertion=client_assertion,
    )
    if isinstance(client, JSONResponse):
        return client
    if client["client_type"] != "normal":
        return _token_error(
            "unauthorized_client", "Client is not authorized for the authorization code flow"
        )
    if request_uri is not None:
        return _token_error(
            "invalid_request", "The request_uri parameter cannot be pushed (RFC 9126 section 2.1)."
        )

    params = AuthorizeParams(
        client_id=client["client_id"],
        redirect_uri=redirect_uri,
        response_type=response_type,
        state=state,
        scope=scope,
        nonce=nonce,
        code_challenge=code_challenge,
        code_challenge_method=code_challenge_method,
        prompt=prompt,
        max_age=max_age,
        login_hint=login_hint,
        id_token_hint=id_token_hint,
        request_object=request_object,
        response_mode=response_mode,
        display=display,
        ui_locales=ui_locales,
        claims_locales=claims_locales,
        acr_values=acr_values,
    )
    if request_object is not None:
        try:
            carried = oauth2_request_objects_service.resolve_request_object(
                tenant_id,
                client,
                request_object=request_object,
                request_uri=None,
                issuer=tenant_base_url(request),
                query_client_id=client["client_id"],
                query_response_type=response_type,
            )
        except ValidationError as exc:
            return _token_error(exc.code or "invalid_request_object", exc.message)
        params = replace(params, **carried, request_object=None)

    if not params.redirect_uri or params.redirect_uri not in (client["redirect_uris"] or []):
        return _token_error(
            "invalid_request", "The redirect_uri is missing or does not match registered URIs."
        )
    if (params.response_mode or DEFAULT_RESPONSE_MODE) not in SUPPORTED_RESPONSE_MODES:
        return _token_error("invalid_request", "Unsupported response_mode. Use query or form_post.")
    parameter_error = _parameter_error(params)
    if parameter_error is not None:
        return _token_error(*parameter_error)

    pushed = oauth2_par_service.push_authorization_request(
        tenant_id, client, {k: v for k, v in params.as_query() if k != "client_id"}
    )
    return JSONResponse(
        PushedAuthorizationResponse(
            request_uri=pushed.request_uri, expires_in=pushed.expires_in
        ).model_dump(),
        status_code=201,
        headers=_TOKEN_RESPONSE_HEADERS,
    )


# ============================================================================
# Introspection (POST /oauth2/introspect) and Revocation (POST /oauth2/revoke)
# ============================================================================


@router.post("/introspect")
def introspection_endpoint(
    request: Request,
    tenant_id: Annotated[str, Depends(get_tenant_id_from_request)],
    token: Annotated[str, Form(max_length=255)],
    token_type_hint: Annotated[str | None, Form(max_length=50)] = None,
    client_id: Annotated[str | None, Form(max_length=255)] = None,
    client_secret: Annotated[str | None, Form(max_length=255)] = None,
    client_assertion_type: Annotated[str | None, Form(max_length=255)] = None,
    client_assertion: Annotated[str | None, Form(max_length=_CLIENT_ASSERTION_MAX_LENGTH)] = None,
) -> Response:
    """
    OAuth 2.0 Token Introspection (RFC 7662).

    The caller authenticates as a client, the same ways as at the token
    endpoint (``client_secret_basic``, ``client_secret_post``, or
    ``private_key_jwt``). A public client cannot authenticate, so it cannot
    introspect (``invalid_client``).
    A client sees
    the tokens issued to it; a client an admin has allowed to introspect all
    tenant tokens also sees every other token in the tenant. Anything else,
    including an unknown, expired, or revoked token, is ``{"active": false}``.

    Responses carry ``Cache-Control: no-store``. Errors use the token endpoint's
    RFC 6749 section 5.2 format (``invalid_client`` is a 401).

    Form Data:
        token: The access or refresh token to describe (required)
        token_type_hint: "access_token" or "refresh_token" (optional; accepted
            and ignored, since the token is found either way)
        client_id: OAuth2 client ID (client_secret_post; omit when using Basic)
        client_secret: OAuth2 client secret (client_secret_post; omit when using Basic)
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
            (private_key_jwt only)
        client_assertion: The signed client assertion JWT (private_key_jwt only)

    Returns:
        ``active`` and, for an active token, ``scope``, ``client_id``, ``sub``,
        ``token_type`` (access tokens), ``exp``, ``iat``, and ``iss``.
    """
    client = _authenticate_client(
        request,
        tenant_id,
        client_id,
        client_secret,
        client_assertion_type=client_assertion_type,
        client_assertion=client_assertion,
    )
    if isinstance(client, JSONResponse):
        return client

    body = oauth2_tokens_service.introspect_token(
        tenant_id, client, token, issuer=tenant_base_url(request)
    )
    return JSONResponse(body, headers=_TOKEN_RESPONSE_HEADERS)


@router.post("/revoke")
def revocation_endpoint(
    request: Request,
    tenant_id: Annotated[str, Depends(get_tenant_id_from_request)],
    token: Annotated[str, Form(max_length=255)],
    token_type_hint: Annotated[str | None, Form(max_length=50)] = None,
    client_id: Annotated[str | None, Form(max_length=255)] = None,
    client_secret: Annotated[str | None, Form(max_length=255)] = None,
    client_assertion_type: Annotated[str | None, Form(max_length=255)] = None,
    client_assertion: Annotated[str | None, Form(max_length=_CLIENT_ASSERTION_MAX_LENGTH)] = None,
) -> Response:
    """
    OAuth 2.0 Token Revocation (RFC 7009).

    The caller authenticates as a client, the same ways as at the token
    endpoint; a public client sends ``client_id`` alone (RFC 7009 section
    2.1). A client revokes only tokens issued to it. Revoking a refresh
    token also revokes the access tokens issued from it; revoking an access
    token leaves its refresh token valid.

    Always 200 with an empty body once the client is authenticated, including
    for an unknown, expired, already revoked, or another client's token
    (RFC 7009 section 2.2), so the response never reveals whether a token
    exists. Errors use the token endpoint's RFC 6749 section 5.2 format.

    Form Data:
        token: The access or refresh token to revoke (required)
        token_type_hint: "access_token" or "refresh_token" (optional; accepted
            and ignored, since the token is found either way)
        client_id: OAuth2 client ID (client_secret_post or a public client; omit
            when using Basic)
        client_secret: OAuth2 client secret (client_secret_post; omit when using Basic
            and for a public client)
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
            (private_key_jwt only)
        client_assertion: The signed client assertion JWT (private_key_jwt only)
    """
    client = _authenticate_client(
        request,
        tenant_id,
        client_id,
        client_secret,
        client_assertion_type=client_assertion_type,
        client_assertion=client_assertion,
        allow_public=True,
    )
    if isinstance(client, JSONResponse):
        return client

    oauth2_tokens_service.revoke_token(tenant_id, client, token)
    return Response(status_code=200, headers=_TOKEN_RESPONSE_HEADERS)
