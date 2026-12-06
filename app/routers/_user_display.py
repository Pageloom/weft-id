"""Display helpers for pages that show who is signed in."""

import services.emails as emails_service


def with_primary_email(user: dict) -> dict:
    """The signed-in user dict plus ``email``, their primary address.

    The session user dict carries no email; pages such as the consent,
    sign-in-again, sign-out and device pages show it under the name.
    """
    email = emails_service.get_primary_email(str(user["tenant_id"]), str(user["id"]))
    return {**user, "email": email or ""}
