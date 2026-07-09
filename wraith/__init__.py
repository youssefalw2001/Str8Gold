"""wraith - auth token bypass matrix scanner.

Given a target URL and an example valid session/JWT, wraith runs 47
documented bypass mutations against every authenticated endpoint it
discovers and reports which mutation grants access.

Attack classes:
  - JWT header attacks: alg:none, algorithm confusion, kid injection,
    jku/x5u swap, embedded JWK
  - JWT claim tampering: exp/nbf/iss/aud/sub/role forgery
  - JWT signature attacks: empty, missing, truncated, cross-token,
    weak-secret HS256 dictionary crack + re-sign
  - Session token analysis: entropy, sequential-ID, cookie flag audit,
    fixation, refresh rotation
  - Request-layer attacks: X-Forwarded-For spoofing, X-Original-URL /
    X-Rewrite-URL ACL bypass, HTTP verb tampering, method override,
    Authorization header case sensitivity, empty basic-auth
"""
from __future__ import annotations

__version__ = "1.0.0"
