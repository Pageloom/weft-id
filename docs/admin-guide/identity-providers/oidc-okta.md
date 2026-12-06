# OIDC with Okta

Connect Okta as an upstream identity provider so your workforce signs in with their Okta account. This is the OIDC route. Okta can also be connected over [SAML](saml-setup.md), and it can additionally push users into WeftID over [SCIM](inbound-scim-okta.md).

The general mechanics are covered in [OIDC Setup](oidc-setup.md). This page covers what is specific to Okta.

## What the preset supplies

Selecting the **Okta** provider type pre-fills:

* Scopes: `openid profile email`
* Correlation claim: `sub`

The issuer is yours to enter, because every Okta org has its own. Use one of these:

* **Org authorization server**: your Okta domain, for example `https://your-org.okta.com`. This is what most connections use
* **Custom domain**: your custom Okta domain, for example `https://login.example.com`, when your org serves sign-in from one
* **Custom authorization server**: the server's issuer URI, for example `https://your-org.okta.com/oauth2/default`. Use this when you manage claims on an authorization server under **Security > API**

Leave the discovery URL blank. WeftID reads the discovery document from the issuer's well-known path. The issuer must match the `issuer` in that document exactly, or the connection test fails with an issuer mismatch.

Okta's `sub` is the user's Okta ID (it starts with `00u`). It does not change when the user's username or email address changes.

## Step 1: Create the app integration in Okta

1. In the Okta Admin Console, go to **Applications > Applications** and click **Create App Integration**
2. Select **OIDC - OpenID Connect** as the sign-in method and **Web Application** as the application type
3. Give the integration a name
4. Under **Grant type**, keep **Authorization Code**
5. Under **Sign-in redirect URIs**, paste the callback URL from your WeftID connection's Details tab (you can create the WeftID connection first and fill this in afterwards)
6. Under **Assignments**, choose who may use the app. Okta refuses a sign-in from anyone not assigned to it
7. Click **Save**, then copy the **Client ID** and **Client secret** from the app's **General** tab

Keep **Client secret** as the client authentication method. WeftID sends PKCE with every sign-in, so **Require PKCE as additional verification** can stay on.

## Step 2: Configure the WeftID connection

1. In WeftID, go to **Identity Providers > OIDC** and create a connection with provider type **Okta**
2. Enter your issuer (see above)
3. Paste the client ID and the client secret
4. Click **Test Connection**, then enable the connection

![New OIDC connection form with the Okta provider type selected and an Okta domain entered as the issuer](../../assets/screenshots/admin-oidc-connection-new-okta.png)

## Email linking

Okta includes `email_verified` in its tokens, so [email linking](oidc-setup.md#allow-email-linking) can match existing accounts when you turn it on. The security trade-off described there still applies. Okta administrators can set a user's primary email, so turn on email linking only if you trust your Okta administrators with your WeftID accounts.

## Groups

Okta can put the user's groups in the ID token, and WeftID can sync them into IdP groups (see [group claims](oidc-setup.md#group-claims)). Where you configure the claim depends on the issuer:

* **Org authorization server**: on the app's **Sign On** tab, edit **OpenID Connect ID Token** and set a **Groups claim filter**, for example `groups` matching the regex `.*`. Add `groups` to the connection's scopes
* **Custom authorization server**: under **Security > API > Authorization Servers**, open the server's **Claims** tab and add a `groups` claim of value type **Groups**, included in the ID token. Use its filter to limit which groups are released

Then open the connection's **Claim Mapping** tab in WeftID and set the group claim name to `groups`. Okta sends group names, so the synced groups carry the names your Okta admins see.

A broad filter such as `.*` includes **Everyone** and every other group the user is in. Narrow it to the groups that matter for access in WeftID.

## Sign-out

To use **Sign Out at the Provider** (see [OIDC Setup](oidc-setup.md)), add the connection's **Post-Logout Redirect URI** under **Sign-out redirect URIs** on the Okta app's **General** tab. Okta refuses a sign-out request whose redirect URI is not listed there.

## Troubleshooting

**"The 'redirect_uri' parameter must be a Login redirect URI in the client app settings"**
:   The URI registered on the Okta app does not exactly match WeftID's. Copy it again from the connection's Details tab.

**"User is not assigned to the client application"**
:   The user is not assigned to the Okta app, directly or through a group. Assign them under the app's **Assignments** tab.

**Issuer mismatch when testing the connection**
:   The issuer in WeftID differs from the one Okta publishes. Open `<your-issuer>/.well-known/openid-configuration` and copy its `issuer` value into the connection. A custom domain only appears there when the org or authorization server is set to issue tokens with it.

**No groups arrive**
:   The groups claim filter matches none of the user's groups, or `groups` is missing from the connection's scopes (org authorization server). Check the filter and the scopes, then sign in again.
