-- Okta preset for OIDC upstream connections.
--
-- oidc_idp_connections.provider_type gains 'okta'. Okta is spec OIDC with
-- an admin-supplied issuer (the org's domain), so no new columns are needed.

SET LOCAL ROLE appowner;

ALTER TABLE public.oidc_idp_connections
    DROP CONSTRAINT oidc_idp_connections_provider_type_check;

ALTER TABLE public.oidc_idp_connections
    ADD CONSTRAINT oidc_idp_connections_provider_type_check
    CHECK ((provider_type = ANY (ARRAY[
        'generic'::text, 'google'::text, 'entra'::text, 'okta'::text,
        'microsoft'::text, 'linkedin'::text, 'gitlab'::text,
        'github'::text, 'discord'::text, 'facebook'::text, 'apple'::text
    ])));
