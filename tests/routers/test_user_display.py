"""Tests for routers/_user_display.py and the pages that show the signed-in email.

The session user dict from ``get_current_user`` carries no ``email`` (the
``test_user`` fixture does, which once hid a blank "Signed in as" line), so
the page tests sign in with the email stripped.
"""

import time

import pytest
from routers._user_display import with_primary_email


def _session_user(user: dict) -> dict:
    return {k: v for k, v in user.items() if k != "email"}


class TestWithPrimaryEmail:
    def test_adds_primary_email(self, test_user):
        result = with_primary_email(_session_user(test_user))
        assert result["email"] == test_user["email"]
        assert result["id"] == test_user["id"]

    def test_leaves_input_untouched(self, test_user):
        user = _session_user(test_user)
        with_primary_email(user)
        assert "email" not in user

    def test_no_primary_email_is_blank(self, test_user, mocker):
        mocker.patch("routers._user_display.emails_service.get_primary_email", return_value=None)
        assert with_primary_email(_session_user(test_user))["email"] == ""


@pytest.fixture
def signed_in(client, test_tenant_host, test_user, override_auth, mocker):
    session = {"user_id": str(test_user["id"]), "session_start": int(time.time())}
    mocker.patch(
        "starlette.requests.Request.session",
        new_callable=lambda: property(lambda self: session),
    )
    override_auth(_session_user(test_user))

    class _Client:
        def get(self, url, **kw):
            kw.setdefault("follow_redirects", False)
            return client.get(url, headers={"Host": test_tenant_host}, **kw)

        def post(self, url, **kw):
            kw.setdefault("follow_redirects", False)
            return client.post(url, headers={"Host": test_tenant_host}, **kw)

    return _Client()


def _make_client(test_tenant, test_admin_user, **kw):
    import database

    row = database.oauth2.create_normal_client(
        tenant_id=test_tenant["id"],
        tenant_id_value=str(test_tenant["id"]),
        name="Display Test App",
        redirect_uris=["https://app.example.com/callback"],
        created_by=str(test_admin_user["id"]),
        **kw,
    )
    database.oauth2.update_client_oidc_settings(
        test_tenant["id"], row["client_id"], oidc_enabled=True, available_to_all=True
    )
    return row


def _authorize(client_row, **extra):
    return {
        "response_type": "code",
        "client_id": client_row["client_id"],
        "redirect_uri": "https://app.example.com/callback",
        "scope": "openid profile",
        "state": "s",
        **extra,
    }


class TestPagesShowEmail:
    def test_device_entry(self, signed_in, test_user):
        response = signed_in.get("/device")
        assert response.status_code == 200
        assert f"Signed in as {test_user['email']}." in response.text

    def test_device_confirm(self, signed_in, test_user, test_tenant, test_admin_user):
        import database

        row = _make_client(test_tenant, test_admin_user, device_grant_enabled=True)
        started = database.oauth2.create_device_code(
            test_tenant["id"], str(test_tenant["id"]), str(row["id"]), "openid"
        )
        response = signed_in.post("/device", data={"user_code": started["user_code"]})
        assert response.status_code == 200
        assert 'action="/device/decision"' in response.text
        assert test_user["email"] in response.text

    def test_consent(self, signed_in, test_user, test_tenant, test_admin_user):
        row = _make_client(test_tenant, test_admin_user)
        response = signed_in.get("/oauth2/authorize", params=_authorize(row))
        assert response.status_code == 200
        assert 'name="auth_request_id"' in response.text
        assert test_user["email"] in response.text

    def test_sign_in_again(self, signed_in, test_user, test_tenant, test_admin_user):
        row = _make_client(test_tenant, test_admin_user)
        response = signed_in.get("/oauth2/authorize", params=_authorize(row, prompt="login"))
        assert 'id="reauth-confirm"' in response.text
        assert test_user["email"] in response.text

    def test_sign_out_confirmation(self, signed_in, test_user):
        response = signed_in.get("/oauth2/logout")
        assert response.status_code == 200
        assert test_user["email"] in response.text
