"""Pydantic schemas for OIDC upstream (relying-party) connection management.

Mirrors the SAML IdP schema shape in ``schemas.saml`` for the consuming
direction of OIDC. The client secret is write-only: it is accepted on create
and update but never returned; read paths expose a ``client_secret_set``
boolean instead.
"""

from datetime import datetime
from typing import Annotated

from constants.user_attributes import ATTRIBUTE_KEYS
from pydantic import BaseModel, ConfigDict, Field, field_validator

# The provider types an admin can create (the database CHECK lists the same).
PROVIDER_TYPES = (
    "generic",
    "google",
    "entra",
    "okta",
    "microsoft",
    "linkedin",
    "gitlab",
    "github",
    "discord",
    "facebook",
    "apple",
)
_PROVIDER_TYPE_PATTERN = f"^({'|'.join(PROVIDER_TYPES)})$"

# A GitHub organization login: alphanumerics and single hyphens, up to 39
# characters, not starting with a hyphen.
GITHUB_ORG_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}$"
MAX_GITHUB_ALLOWED_ORGS = 100

# Apple team and key ids: ten upper-case letters and digits.
APPLE_ID_PATTERN = r"^[A-Z0-9]{10}$"

# An Apple ``.p8`` key is about 250 characters; the column holds it encrypted.
MAX_APPLE_PRIVATE_KEY_LENGTH = 2000

GitHubOrgList = list[Annotated[str, Field(max_length=39, pattern=GITHUB_ORG_PATTERN)]]

DEFAULT_CLAIM_MAPPING = {
    "email": "email",
    "first_name": "given_name",
    "last_name": "family_name",
}

# The fixed claim-mapping keys. These are not in the standard attribute
# registry because they map to first-class user columns, not user_attributes
# rows.
_FIXED_CLAIM_KEYS = frozenset({"email", "first_name", "last_name"})


def _validate_claim_mapping_keys(value: dict[str, str] | None) -> dict[str, str] | None:
    """Drop claim-mapping keys outside the fixed set or the standard registry.

    The claim_mapping is ``{weftid_attribute: oidc_claim}``. Allowed keys =
    fixed set (email/first_name/last_name) ∪ standard attribute registry keys.
    Unknown attribute keys are dropped (per the Iteration 5 spec) so the mirror
    writer never sees an unknown key. This keeps the PATCH and PUT paths
    consistent: both silently discard unknown keys rather than one rejecting
    and the other dropping.
    """
    if value is None:
        return value
    allowed = _FIXED_CLAIM_KEYS | ATTRIBUTE_KEYS
    return {k: v for k, v in value.items() if k in allowed}


class OIDCConnectionCreate(BaseModel):
    """Request schema for creating an OIDC connection."""

    name: str = Field(..., min_length=1, max_length=120)
    provider_type: str = Field(..., max_length=50, pattern=_PROVIDER_TYPE_PATTERN)
    # issuer is optional at the schema level: the service layer composes it
    # from the preset (Google) or from ``entra_tenant_id`` (Entra) when the
    # caller does not supply one. Generic still requires an explicit issuer,
    # enforced in the service layer.
    issuer: str | None = Field(None, max_length=2048)
    discovery_url: str | None = Field(None, max_length=2048)
    authorization_endpoint: str | None = Field(None, max_length=2048)
    token_endpoint: str | None = Field(None, max_length=2048)
    userinfo_endpoint: str | None = Field(None, max_length=2048)
    jwks_uri: str | None = Field(None, max_length=2048)
    end_session_endpoint: str | None = Field(None, max_length=2048)
    client_id: str | None = Field(None, max_length=255)
    # The column stores the *encrypted* secret (Fernet adds ~44 bytes + base64
    # expansion), so the plaintext bound must be lower than the column's 4096
    # CHECK. 3000 chars encrypts to ~4088, safely under the limit.
    client_secret: str | None = Field(None, max_length=3000)
    scopes: str | None = Field(None, max_length=500)
    claim_mapping: dict[
        Annotated[str, Field(max_length=255)], Annotated[str, Field(max_length=255)]
    ] = Field(default_factory=lambda: dict(DEFAULT_CLAIM_MAPPING))

    @field_validator("claim_mapping")
    @classmethod
    def _validate_claim_mapping(cls, value: dict[str, str]) -> dict[str, str]:
        return _validate_claim_mapping_keys(value) or {}

    # Defaults to None so the service layer can distinguish "caller left it
    # unset" (apply the preset's correlation claim) from "caller explicitly
    # chose 'sub'". The service layer falls back to "sub" when neither the
    # preset nor the caller specifies one.
    correlation_claim: str | None = Field(None, max_length=50)
    group_claim_source: str | None = Field(None, max_length=255)
    group_claim_name_key: str | None = Field(None, max_length=100)
    hosted_domain: str | None = Field(None, max_length=253)
    entra_tenant_id: str | None = Field(None, max_length=100)
    is_enabled: bool = False
    is_default: bool = False
    require_platform_mfa: bool = False
    jit_provisioning: bool = False
    allow_email_linking: bool = False
    sign_out_at_idp: bool = False
    show_on_login: bool = False
    # GitHub only: organizations a user must belong to (one is enough).
    github_allowed_orgs: GitHubOrgList | None = Field(None, max_length=MAX_GITHUB_ALLOWED_ORGS)
    # Apple only: the client secret is a JWT signed with this key (write-only).
    apple_team_id: str | None = Field(None, max_length=10, pattern=APPLE_ID_PATTERN)
    apple_key_id: str | None = Field(None, max_length=10, pattern=APPLE_ID_PATTERN)
    apple_private_key: str | None = Field(None, max_length=MAX_APPLE_PRIVATE_KEY_LENGTH)


class OIDCConnectionUpdate(BaseModel):
    """Request schema for updating an OIDC connection (all fields optional)."""

    name: str | None = Field(None, min_length=1, max_length=120)
    issuer: str | None = Field(None, min_length=1, max_length=2048)
    discovery_url: str | None = Field(None, max_length=2048)
    authorization_endpoint: str | None = Field(None, max_length=2048)
    token_endpoint: str | None = Field(None, max_length=2048)
    userinfo_endpoint: str | None = Field(None, max_length=2048)
    jwks_uri: str | None = Field(None, max_length=2048)
    end_session_endpoint: str | None = Field(None, max_length=2048)
    client_id: str | None = Field(None, max_length=255)
    # See OIDCConnectionCreate: the encrypted form is what the column stores.
    client_secret: str | None = Field(None, max_length=3000)
    scopes: str | None = Field(None, max_length=500)
    claim_mapping: (
        dict[Annotated[str, Field(max_length=255)], Annotated[str, Field(max_length=255)]] | None
    ) = None

    @field_validator("claim_mapping")
    @classmethod
    def _validate_claim_mapping(cls, value: dict[str, str] | None) -> dict[str, str] | None:
        return _validate_claim_mapping_keys(value)

    correlation_claim: str | None = Field(None, max_length=50)
    group_claim_source: str | None = Field(None, max_length=255)
    group_claim_name_key: str | None = Field(None, max_length=100)
    hosted_domain: str | None = Field(None, max_length=253)
    entra_tenant_id: str | None = Field(None, max_length=100)
    require_platform_mfa: bool | None = None
    jit_provisioning: bool | None = None
    allow_email_linking: bool | None = None
    sign_out_at_idp: bool | None = None
    show_on_login: bool | None = None
    # An empty list clears the restriction; None leaves it unchanged.
    github_allowed_orgs: GitHubOrgList | None = Field(None, max_length=MAX_GITHUB_ALLOWED_ORGS)
    # Apple only: the client secret is a JWT signed with this key (write-only).
    apple_team_id: str | None = Field(None, max_length=10, pattern=APPLE_ID_PATTERN)
    apple_key_id: str | None = Field(None, max_length=10, pattern=APPLE_ID_PATTERN)
    apple_private_key: str | None = Field(None, max_length=MAX_APPLE_PRIVATE_KEY_LENGTH)


class OIDCConnectionConfig(BaseModel):
    """Response schema for an OIDC connection configuration."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    provider_type: str
    provider_label: str
    email_linking_trusted: bool
    uses_discovery: bool
    issuer: str
    discovery_url: str | None
    authorization_endpoint: str | None
    token_endpoint: str | None
    userinfo_endpoint: str | None
    jwks_uri: str | None
    end_session_endpoint: str | None
    discovery_fetched_at: datetime | None
    discovery_error: str | None
    client_id: str | None
    client_secret_set: bool
    scopes: str | None
    claim_mapping: dict[str, str]
    correlation_claim: str
    group_claim_source: str | None
    group_claim_name_key: str | None
    hosted_domain: str | None
    entra_tenant_id: str | None
    is_enabled: bool
    is_default: bool
    require_platform_mfa: bool
    jit_provisioning: bool
    allow_email_linking: bool
    sign_out_at_idp: bool
    show_on_login: bool
    github_allowed_orgs: list[str]
    apple_team_id: str | None
    apple_key_id: str | None
    apple_private_key_set: bool
    callback_url: str
    backchannel_logout_url: str
    post_logout_redirect_uri: str
    created_at: datetime
    updated_at: datetime


class OIDCConnectionListItem(BaseModel):
    """Simplified OIDC connection for list views."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    provider_type: str
    provider_label: str
    uses_discovery: bool
    is_enabled: bool
    is_default: bool
    show_on_login: bool
    discovery_url: str | None
    discovery_fetched_at: datetime | None
    discovery_error: str | None
    created_at: datetime


class OIDCConnectionListResponse(BaseModel):
    """Response schema for the OIDC connection list."""

    items: list[OIDCConnectionListItem]
    total: int


class OIDCLoginButton(BaseModel):
    """A "Continue with ..." button on the sign-in page."""

    connection_id: str
    provider_type: str
    label: str
    logo: str | None


class OIDCUserLink(BaseModel):
    """One upstream OIDC identity linked to a user."""

    connection_id: str
    connection_name: str
    provider_type: str
    provider_label: str
    connection_enabled: bool
    sub: str
    created_at: datetime
    last_used_at: datetime | None


class OIDCUserLinkList(BaseModel):
    """A user's linked OIDC identities, most recently used first."""

    items: list[OIDCUserLink]


# ============================================================================
# Domain Binding Schemas
# ============================================================================


class OIDCDomainBinding(BaseModel):
    """Domain-to-OIDC-connection binding info."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    domain_id: str
    domain: str
    idp_id: str
    created_at: datetime


class OIDCDomainBindingCreate(BaseModel):
    """Request to bind a domain to an OIDC connection."""

    domain_id: str = Field(..., max_length=36, description="UUID of the privileged domain to bind")


class OIDCDomainBindingList(BaseModel):
    """List of OIDC domain bindings."""

    items: list[OIDCDomainBinding]


class OIDCUnboundDomain(BaseModel):
    """Privileged domain not bound to any OIDC connection."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    domain: str
