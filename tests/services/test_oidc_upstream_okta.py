"""Tests for the Okta OIDC preset.

Covers the registry entry, the server-side defaults applied on create (the
issuer is admin-supplied and required), issuer updates, and the preset
against recorded fixtures under ``tests/fixtures/oidc/okta/``: discovery
parse and ID-token validation. No live network calls.
"""

import json
from unittest.mock import patch
from uuid import uuid4

import jwt
import pytest
from schemas.oidc_upstream import PROVIDER_TYPES, OIDCConnectionCreate, OIDCConnectionUpdate
from services.exceptions import ValidationError
from services.oidc_upstream import discovery as discovery_service
from services.oidc_upstream import id_token as id_token_service
from services.oidc_upstream import jwks as jwks_service
from services.oidc_upstream import presets
from services.oidc_upstream.errors import DiscoveryIssuerMismatchError
from services.types import RequestingUser

from tests.fixtures.oidc import load_fixture, load_fixture_text

BASE_URL = "https://test.example.com"
OKTA_ISSUER = "https://acme.okta.com"
OKTA_CLIENT_ID = "okta-client-123"
OKTA_NONCE = "okta-nonce-1"
OKTA_SUBJECT = "00u1a2b3c4d5e6f7g8h9"


class _FakeResponse:
    def __init__(self, status_code, json_body=None):
        self.status_code = status_code
        self._json_body = json_body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def iter_bytes(self):
        yield json.dumps(self._json_body).encode()


class _FakeClient:
    def __init__(self, response):
        self._response = response

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def stream(self, method, url, **kwargs):
        return self._response


def _super_admin(user, tenant_id):
    return RequestingUser(id=str(user["id"]), tenant_id=tenant_id, role="super_admin")


def _create(tenant, user, **fields):
    from services import oidc_upstream as svc

    fields.setdefault("provider_type", "okta")
    data = OIDCConnectionCreate(
        name=f"Okta {uuid4().hex[:8]}", client_id="cid", client_secret="secret", **fields
    )
    return svc.create_connection(_super_admin(user, tenant["id"]), data, BASE_URL)


class TestRegistry:
    def test_okta_is_a_provider_type(self):
        assert "okta" in PROVIDER_TYPES

    def test_preset(self):
        preset = presets.get_preset("okta")
        assert preset.display_name == "Okta"
        # Every Okta org has its own domain, so there is nothing to pre-fill.
        assert preset.issuer is None
        assert preset.discovery_url is None
        assert preset.scopes == "openid profile email"
        assert preset.correlation_claim == "sub"
        assert preset.token_auth_method == presets.TOKEN_AUTH_BASIC
        assert preset.requires_issuer is True
        assert preset.issuer_overridable is False
        assert preset.uses_discovery is True
        assert preset.email_linking_trusted is True

    def test_button_uses_connection_name(self):
        assert presets.login_button_style("okta") == (None, None)

    def test_defaults_expose_requires_issuer(self):
        assert presets.get_preset_defaults("okta")["requires_issuer"] is True
        assert presets.get_preset_defaults("generic")["requires_issuer"] is True
        assert presets.get_preset_defaults("google")["requires_issuer"] is False

    def test_only_generic_and_okta_require_issuer(self):
        required = [t for t in PROVIDER_TYPES if presets.get_preset(t).requires_issuer]
        assert required == ["generic", "okta"]


class TestCreate:
    def test_org_authorization_server(self, test_tenant, test_super_admin_user):
        conn = _create(test_tenant, test_super_admin_user, issuer=OKTA_ISSUER)
        assert conn.provider_type == "okta"
        assert conn.provider_label == "Okta"
        assert conn.issuer == OKTA_ISSUER
        # Discovery follows the issuer's well-known path.
        assert conn.discovery_url is None
        assert conn.scopes == "openid profile email"
        assert conn.correlation_claim == "sub"

    def test_custom_authorization_server(self, test_tenant, test_super_admin_user):
        issuer = f"{OKTA_ISSUER}/oauth2/default"
        conn = _create(test_tenant, test_super_admin_user, issuer=issuer)
        assert conn.issuer == issuer
        assert conn.discovery_url is None

    def test_explicit_values_respected(self, test_tenant, test_super_admin_user):
        conn = _create(
            test_tenant,
            test_super_admin_user,
            issuer="https://login.acme.example",
            discovery_url="https://login.acme.example/.well-known/openid-configuration",
            scopes="openid profile email groups",
        )
        assert conn.discovery_url == "https://login.acme.example/.well-known/openid-configuration"
        assert conn.scopes == "openid profile email groups"

    def test_issuer_required(self, test_tenant, test_super_admin_user):
        with pytest.raises(ValidationError) as exc_info:
            _create(test_tenant, test_super_admin_user)
        assert exc_info.value.code == "oidc_connection_issuer_required"
        assert "Okta" in exc_info.value.message

    def test_email_linking_allowed(self, test_tenant, test_super_admin_user):
        conn = _create(
            test_tenant, test_super_admin_user, issuer=OKTA_ISSUER, allow_email_linking=True
        )
        assert conn.allow_email_linking is True


class TestUpdate:
    def test_issuer_change_keeps_discovery_following_issuer(
        self, test_tenant, test_super_admin_user
    ):
        from services import oidc_upstream as svc

        ru = _super_admin(test_super_admin_user, test_tenant["id"])
        conn = _create(test_tenant, test_super_admin_user, issuer=OKTA_ISSUER)
        updated = svc.update_connection(
            ru, conn.id, OIDCConnectionUpdate(issuer=f"{OKTA_ISSUER}/oauth2/default"), BASE_URL
        )
        assert updated.issuer == f"{OKTA_ISSUER}/oauth2/default"
        assert updated.discovery_url is None


class TestRecordedFixtures:
    def test_discovery_parses(self, test_tenant, test_super_admin_user):
        conn = _create(test_tenant, test_super_admin_user, issuer=OKTA_ISSUER)
        doc = load_fixture("okta/discovery")
        with patch(
            "services.oidc_upstream.discovery.build_safe_client",
            return_value=_FakeClient(_FakeResponse(200, doc)),
        ):
            row = discovery_service.run_discovery(test_tenant["id"], conn.id)
        assert row["discovery_error"] is None
        assert row["authorization_endpoint"] == f"{OKTA_ISSUER}/oauth2/v1/authorize"
        assert row["token_endpoint"] == f"{OKTA_ISSUER}/oauth2/v1/token"
        assert row["jwks_uri"] == f"{OKTA_ISSUER}/oauth2/v1/keys"
        assert row["end_session_endpoint"] == f"{OKTA_ISSUER}/oauth2/v1/logout"

    def test_discovery_for_another_org_rejected(self, test_tenant, test_super_admin_user):
        conn = _create(test_tenant, test_super_admin_user, issuer="https://other.okta.com")
        with (
            patch(
                "services.oidc_upstream.discovery.build_safe_client",
                return_value=_FakeClient(_FakeResponse(200, load_fixture("okta/discovery"))),
            ),
            pytest.raises(DiscoveryIssuerMismatchError),
        ):
            discovery_service.run_discovery(test_tenant["id"], conn.id)

    def test_id_token_validates_and_correlates(self):
        jwks_service.clear_jwks_cache("t1", "okta")
        with patch(
            "services.oidc_upstream.jwks._fetch_jwks",
            return_value=load_fixture("okta/jwks"),
        ):
            claims = id_token_service.validate_id_token(
                token=load_fixture_text("okta/id_token.jwt").strip(),
                tenant_id="t1",
                connection_id="okta",
                issuer=OKTA_ISSUER,
                client_id=OKTA_CLIENT_ID,
                jwks_uri=load_fixture("okta/discovery")["jwks_uri"],
                nonce=OKTA_NONCE,
            )
        assert claims["sub"] == OKTA_SUBJECT
        assert claims["email_verified"] is True
        assert claims["groups"] == ["Everyone", "Engineering"]

    def test_userinfo_subject_matches_id_token(self):
        assert load_fixture("okta/userinfo")["sub"] == OKTA_SUBJECT

    def test_fixture_signed_by_fixture_key(self):
        # The recorded token verifies against the recorded private key's
        # public half, so the JWKS and token stay a matched pair.
        from cryptography.hazmat.primitives import serialization

        key = serialization.load_pem_private_key(
            load_fixture_text("okta/private_key.pem").encode(), password=None
        )
        claims = jwt.decode(
            load_fixture_text("okta/id_token.jwt").strip(),
            key.public_key(),
            algorithms=["RS256"],
            audience=OKTA_CLIENT_ID,
            issuer=OKTA_ISSUER,
        )
        assert claims["nonce"] == OKTA_NONCE
