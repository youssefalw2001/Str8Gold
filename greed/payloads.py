"""Parameter classification + role-aware payload mutations.

Each parameter in a request is classified by its NAME into an economic
role. Each role has its own payload set aimed at values that break
economic invariants the server should enforce.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any


class Role:
    AMOUNT = "amount"           # money / value fields
    DISCOUNT = "discount"       # discount / coupon percentages
    QUANTITY = "quantity"       # count-type fields
    PRICE = "price"             # unit price fields
    CURRENCY = "currency"       # currency codes
    USER_ID = "user_id"         # user identifiers
    OBJECT_ID = "object_id"     # order/resource ids
    ROLE = "role"               # role/permission fields
    EMAIL = "email"             # email fields (for takeover)
    URL = "url"                 # redirect_uri / callback
    RAW_NUMBER = "raw_number"   # generic numeric
    UNKNOWN = "unknown"


_PATTERNS: list[tuple[str, re.Pattern]] = [
    (Role.DISCOUNT, re.compile(r"(?i)(discount|coupon|promo|voucher|off_percent|percent_off)")),
    (Role.AMOUNT,   re.compile(r"(?i)(amount|total|subtotal|grand_total|charge|payment|paid|balance|credit|debit|refund|payout|value|sum|fee)")),
    (Role.PRICE,    re.compile(r"(?i)(^price$|unit_price|item_price|listing_price|cost)")),
    (Role.QUANTITY, re.compile(r"(?i)(^qty$|quantity|count|num_items|items_count)")),
    (Role.CURRENCY, re.compile(r"(?i)(^currency$|curr|ccy|iso_currency)")),
    (Role.USER_ID,  re.compile(r"(?i)(user_id|userid|user\.id|owner_id|customer_id|account_id|uid|sub$)")),
    (Role.OBJECT_ID, re.compile(r"(?i)(order_id|orderid|order\.id|invoice_id|payment_id|resource_id|object_id|ref$|reference)")),
    (Role.ROLE,     re.compile(r"(?i)(^role$|roles|permission|scope|is_admin|isAdmin|admin$|is_staff|user_type|userType)")),
    (Role.EMAIL,    re.compile(r"(?i)(^email$|user_email|primary_email)")),
    (Role.URL,      re.compile(r"(?i)(redirect_uri|callback|return_url|next_url|continue|target_url)")),
]


@dataclass
class ClassifiedParam:
    path: list[str]     # path within nested body / query
    role: str
    original: Any


def classify_dict(d: dict, path: list[str] | None = None) -> list[ClassifiedParam]:
    """Walk a dict/list structure and classify each leaf by name."""
    out: list[ClassifiedParam] = []
    path = path or []
    if isinstance(d, dict):
        for k, v in d.items():
            new_path = path + [str(k)]
            role = _classify_name(str(k), v)
            if isinstance(v, (dict, list)):
                out.extend(classify_dict(v, new_path))
            elif role != Role.UNKNOWN or _looks_numeric(v):
                out.append(ClassifiedParam(new_path, role if role != Role.UNKNOWN else Role.RAW_NUMBER, v))
    elif isinstance(d, list):
        for i, v in enumerate(d):
            new_path = path + [str(i)]
            if isinstance(v, (dict, list)):
                out.extend(classify_dict(v, new_path))
    return out


def _classify_name(name: str, value: Any) -> str:
    for role, pat in _PATTERNS:
        if pat.search(name):
            return role
    return Role.UNKNOWN


def _looks_numeric(v: Any) -> bool:
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return True
    if isinstance(v, str):
        try:
            float(v)
            return True
        except (ValueError, TypeError):
            return False
    return False


# ---------------------------------------------------------------------------
# Role-aware payload sets
# ---------------------------------------------------------------------------

PAYLOADS: dict[str, list[tuple[Any, str]]] = {
    Role.AMOUNT: [
        (0, "zero"),
        (-1, "negative_one"),
        (-100, "large_negative"),
        (0.01, "sub_dollar"),
        (0.0000001, "sub_cent_float"),
        (9999999999, "large_positive"),
        (2**63 - 1, "int64_max"),
        (-(2**63), "int64_min"),
        ("1e-10", "scientific_tiny"),
        ("1e100", "scientific_huge"),
        ("1,000.00", "comma_formatted"),
        (None, "null"),
        ("", "empty_string"),
        ("NaN", "nan_string"),
        ("Infinity", "infinity_string"),
    ],
    Role.DISCOUNT: [
        (100, "full_discount"),
        (101, "over_100_percent"),
        (200, "double_discount"),
        (999, "extreme_discount"),
        (-10, "negative_discount"),
        ("100", "string_hundred"),
        (0, "zero_discount"),
    ],
    Role.QUANTITY: [
        (0, "zero_qty"),
        (-1, "negative_qty"),
        (999999, "large_qty"),
        (2**31, "int32_overflow"),
        (0.5, "fractional_qty"),
        (-0.01, "sub_cent_negative"),
        ("1e10", "scientific_qty"),
    ],
    Role.PRICE: [
        (0, "zero_price"),
        (0.01, "one_cent"),
        (-1, "negative_price"),
        (999999999, "huge_price"),
    ],
    Role.CURRENCY: [
        ("IDR", "swap_idr"),
        ("VND", "swap_vnd"),
        ("XXX", "unknown_iso"),
        ("", "empty"),
        (None, "null"),
        ("usd", "lowercase"),
        ("USD ", "trailing_space"),
    ],
    Role.USER_ID: [
        (1, "admin_id_1"),
        (0, "admin_id_0"),
        ("1", "admin_id_str"),
        ("admin", "admin_string"),
        ("00000000-0000-0000-0000-000000000000", "null_uuid"),
        ("../admin", "path_traversal"),
    ],
    Role.OBJECT_ID: [
        # increment / decrement will be applied dynamically from the original
    ],
    Role.ROLE: [
        ("admin", "admin_string"),
        ("superuser", "superuser"),
        ("root", "root"),
        (["admin", "superuser"], "array_of_admin"),
        (True, "bool_true"),
        ({"admin": True}, "object_admin_true"),
    ],
    Role.EMAIL: [
        ("attacker@evil.example", "email_takeover"),
        ("admin@target.example", "admin_email_claim"),
    ],
    Role.URL: [
        ("https://attacker.example/callback", "off_site_redirect"),
        ("//attacker.example/", "protocol_relative"),
        ("javascript:alert(1)", "js_scheme"),
        ("https://target.example.attacker.example", "confusion_suffix"),
    ],
    Role.RAW_NUMBER: [
        (0, "zero"),
        (-1, "negative"),
        (2**63 - 1, "int64_max"),
    ],
}


def mutations_for(param: ClassifiedParam) -> list[tuple[Any, str]]:
    """Return a list of (value, label) tuples for a classified parameter."""
    base = list(PAYLOADS.get(param.role, []))
    if param.role in (Role.OBJECT_ID, Role.USER_ID) and _looks_numeric(param.original):
        try:
            n = int(float(param.original))
            base.extend([
                (n - 1, "decrement"),
                (n + 1, "increment"),
                (1, "id_1"),
                (0, "id_0"),
            ])
        except (ValueError, TypeError):
            pass
    return base
