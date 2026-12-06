# Identity Providers

WeftID authenticates users directly with its own password and two-step verification system. Optionally, federate with external identity providers (Okta, Entra ID, Google Workspace, Keycloak, Auth0, or any SAML 2.0 or OpenID Connect provider) so users can sign in with their existing credentials instead.

SAML and OIDC are peers. A tenant can run connections of both kinds at the same time, and each connection is managed independently.

- [SAML Setup](saml-setup.md) — Configure a SAML identity provider connection
- [OIDC Setup](oidc-setup.md) — Configure an OpenID Connect connection for any spec-compliant provider
- [OIDC with Google Workspace](oidc-google.md) — Step-by-step setup for Google as an OIDC provider
- [OIDC with Microsoft Entra ID](oidc-entra.md) — Step-by-step setup for Entra as an OIDC provider
- [OIDC with Okta](oidc-okta.md) — Step-by-step setup for an Okta org as an OIDC provider
- [OIDC with Microsoft personal accounts](oidc-microsoft.md) — Step-by-step setup for Outlook.com and other personal Microsoft accounts
- [OIDC with LinkedIn](oidc-linkedin.md) — Step-by-step setup for LinkedIn as an OIDC provider
- [OIDC with GitLab](oidc-gitlab.md) — Step-by-step setup for gitlab.com or a self-managed GitLab
- [Sign in with GitHub](oidc-github.md) — Step-by-step setup for GitHub, optionally limited to members of your GitHub organizations
- [Sign in with Discord](oidc-discord.md) — Step-by-step setup for Discord
- [Sign in with Facebook](oidc-facebook.md) — Step-by-step setup for Facebook, including taking the Meta app live
- [Sign in with Apple](oidc-apple.md) — Step-by-step setup for Apple, including the signing key and private relay email
- [Sign-in page buttons](login-buttons.md) — Put "Continue with ..." buttons for OIDC providers on the sign-in page
- [Account linking](account-linking.md) — How one account links to several OIDC providers, and what WeftID refuses
- [Inbound SCIM Overview](inbound-scim.md) — Let the upstream IdP push user and group changes into WeftID over SCIM 2.0
- [Inbound SCIM (Okta)](inbound-scim-okta.md) — Step-by-step setup for Okta as the SCIM client
- [Inbound SCIM (Entra)](inbound-scim-entra.md) — Step-by-step setup for Microsoft Entra ID as the SCIM client
- [Domain Routing](privileged-domains.md) — Privileged email domains for IdP routing and group auto-assignment
