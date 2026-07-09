"""greed - economic-abuse business-logic fuzzer.

Given a HAR export or Burp session, greed classifies every parameter by
economic role (amount, discount, quantity, price, currency, id, role)
and replays with role-aware mutations focused on economic impact:

  - amount: 0, negative, sub-cent, overflow, scientific notation
  - discount: >100%, negative, string-in-number
  - quantity: 0, negative, max-int, float in an int field
  - id: increment/decrement, admin IDs, UUID -> sequential
  - currency: swap USD -> IDR, unknown code, empty
  - HTTP verb: repeat with GET/PUT/PATCH/DELETE, method-override header
"""
from __future__ import annotations

__version__ = "1.0.0"
