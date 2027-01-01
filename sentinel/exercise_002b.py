"""Learner's final SNT-002B exercise; intentionally preserved."""


def authorize(token, requests_count):

    if token.get("signature_valid") is not True:
        return ("DENY", 401)

    if token.get("expired") is not False:
        return ("DENY", 401)

    if token.get("permission_valid") is not True:
        return ("DENY", 403)

    # Accès autorisé
    return ("ALLOW", 200)
