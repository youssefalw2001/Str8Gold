"""phantom - OAuth / OIDC / SAML attack framework.

Attack surfaces:

  OAuth 2.0 / OIDC:
    - Missing / weak / predictable state parameter (CSRF on callback)
    - redirect_uri validation bypasses:
        * suffix confusion (legit.com.attacker.com)
        * path/fragment injection
        * scheme downgrade
        * subdomain wildcard abuse
        * null-byte / URL-encoded traversal
        * open redirect chain
    - PKCE downgrade (S256 -> plain, or PKCE dropped entirely)
    - Code reuse (authorization code accepted twice)
    - id_token validation gaps:
        * aud claim not checked
        * nonce claim not verified
        * iss claim not validated
        * signature algorithm confusion (delegate wraith)
    - OIDC discovery poisoning via .well-known/openid-configuration

  SAML:
    - XML signature wrapping (XSW1-XSW8 variants)
    - Unsigned assertion acceptance
"""
from __future__ import annotations

__version__ = "1.0.0"
