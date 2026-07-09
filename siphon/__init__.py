"""siphon - GraphQL abuse framework.

Attack surfaces:
  - Introspection (with Clairvoyance-style fallback via field-suggestion
    errors when introspection is 'disabled')
  - Query cost estimation and depth-bomb DoS surface probe
  - Alias-based batch abuse (execute N mutations in one HTTP request to
    bypass per-request rate limits and promo budgets)
  - Array-batching abuse (JSON-array of operations, same class)
  - Field-level auth diff (some fields skip the auth middleware)
  - CSRF probe (GraphQL over GET without CSRF token)
  - Circular fragment / infinite recursion DoS surface
"""
from __future__ import annotations

__version__ = "1.0.0"
