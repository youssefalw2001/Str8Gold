"""Live gmgn.ai authenticated probe — find the launch-time signature
that separates 20-50x runners from rugs.

Correct API shape (learned from dump_shape.py):
  /defi/quotation/v1/rank/sol/swaps/{tf}  -> data.rank[]  (recent swaps)
  /defi/quotation/v1/pairs/sol/new_pairs/{tf} -> data.pairs[] (new pairs)
  Each token has: history_highest_market_cap, initial_liquidity,
  renounced_mint, renounced_freeze_account, burn_ratio, holder_count,
  top_10_holder_rate, dev_token_burn_ratio, creator_token_status,
  fund_from_address, launchpad, is_wash_trading, hot_level, etc.
"""
from __future__ import annotations

import asyncio
import json
import logging
import statistics
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

import aiohttp

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)
log = logging.getLogger("gmgn-probe")

HERE = Path(__file__).parent
COOKIES_PATH = HERE / "cookies.json"
OUTPUT_PATH = HERE / "analysis.json"

BASE = "https://gmgn.ai"
BROWSER_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36"
    ),
    "Accept": "application/json, text/plain, */*",
    "Accept-Language": "en-US,en;q=0.9",
    "Accept-Encoding": "gzip, deflate",
    "Origin": BASE,
    "Referer": f"{BASE}/",
    "Sec-Fetch-Dest": "empty",
    "Sec-Fetch-Mode": "cors",
    "Sec-Fetch-Site": "same-origin",
}


def load_cookies() -> dict[str, str]:
    return {c["name"]: c["value"]
             for c in json.loads(COOKIES_PATH.read_text())}


async def api_get(session, path, params=None):
    try:
        async with session.get(f"{BASE}{path}", params=params,
                                 timeout=aiohttp.ClientTimeout(total=20)) as r:
            if r.status != 200:
                return None
            return await r.json()
    except Exception as e:
        log.debug("GET %s failed: %s", path, e)
        return None


def _num(v, default=0.0):
    try:
        return float(v)
    except (ValueError, TypeError):
        return default


def _bool01(v):
    return v in (1, "1", True, "true", "True")


def extract(t: dict) -> dict:
    """Extract the full feature set from a gmgn token/rank entry."""
    base = t.get("base_token_info") if "base_token_info" in t else {}
    def g(key, alt=None, from_base=False):
        if from_base and base:
            v = base.get(key)
            if v not in (None, ""):
                return v
        return t.get(key, alt)

    address = g("address") or (base.get("address") if base else "")
    creator = g("creator") or (base.get("creator") if base else "")
    fund_from = g("fund_from_address") or (base.get("fund_from_address") if base else "")

    open_ts = _num(g("open_timestamp") or g("creation_timestamp") or
                     (base.get("creation_timestamp") if base else 0))

    initial_liq = _num(g("initial_liquidity"))
    current_mc = _num(g("market_cap"))
    peak_mc = _num(g("history_highest_market_cap") or current_mc)

    hot_level = _num(g("hot_level"))
    is_wash = bool(g("is_wash_trading"))

    return {
        "address": address, "symbol": g("symbol") or (base.get("symbol") if base else ""),
        "name": g("name") or (base.get("name") if base else ""),
        "open_timestamp": open_ts, "age_seconds": None,

        # Outcome metrics
        "initial_liquidity_usd": initial_liq,
        "current_market_cap_usd": current_mc,
        "peak_market_cap_usd": peak_mc,
        "peak_over_current": peak_mc / current_mc if current_mc > 0 else 0,

        # Activity
        "swaps": _num(g("swaps")),
        "buys": _num(g("buys")),
        "sells": _num(g("sells")),
        "volume_usd": _num(g("volume")),
        "price_change_pct": _num(g("price_change_percent")),
        "price_change_1m": _num(g("price_change_percent1m")),
        "price_change_5m": _num(g("price_change_percent5m")),
        "price_change_1h": _num(g("price_change_percent1h")),

        # Holder concentration
        "holder_count": _num(g("holder_count")),
        "top_10_holder_rate": _num(g("top_10_holder_rate")),
        "dev_team_hold_rate": _num(g("dev_team_hold_rate")),
        "creator_token_status": g("creator_token_status", ""),
        "creator_closed": bool(g("creator_close")),

        # Rug primitives
        "renounced_mint": _bool01(g("renounced_mint")),
        "renounced_freeze": _bool01(g("renounced_freeze_account")),
        "burn_ratio": _num(g("burn_ratio")),
        "burn_status": g("burn_status", ""),
        "dev_token_burn_ratio": _num(g("dev_token_burn_ratio")),

        # gmgn's own labeling
        "hot_level": hot_level,
        "is_wash_trading": is_wash,
        "is_show_alert": bool(g("is_show_alert")),
        "image_dup": g("image_dup", "0"),        # duplicate logo of another token
        "cto_flag": _num(g("cto_flag")),         # community takeover flag
        "twitter_change_flag": _num(g("twitter_change_flag")),
        "twitter_rename_count": _num(g("twitter_rename_count")),
        "twitter_del_post_token_count": _num(g("twitter_del_post_token_count")),
        "launchpad": g("launchpad") or (base.get("launchpad") if base else ""),
        "launchpad_platform": g("launchpad_platform", ""),

        # Provenance
        "creator": creator, "fund_from_address": fund_from,

        # Socials
        "twitter": g("twitter_username", ""),
        "website": g("website", ""),
        "telegram": g("telegram", ""),
    }


def outcome_class(f: dict) -> str:
    """Classify by history_highest_market_cap achieved.

    Pump.fun tokens launch at ~$5k MC. Multipliers below assume that baseline.
    """
    peak = f["peak_market_cap_usd"]
    if peak >= 250_000:   # 50x+
        return "runner_50x_plus"
    if peak >= 100_000:   # 20x-50x
        return "runner_20_to_50x"
    if peak >= 30_000:    # 5x-20x
        return "runner_5_to_20x"
    if peak >= 10_000:    # 2x-5x
        return "small_pump"
    return "dud"


def stat(vals):
    vals = [v for v in vals if isinstance(v, (int, float)) and v is not None]
    if not vals:
        return {"n": 0}
    return {"n": len(vals), "median": round(statistics.median(vals), 3),
            "mean": round(statistics.mean(vals), 3),
            "min": round(min(vals), 3), "max": round(max(vals), 3),
            "p25": round(sorted(vals)[len(vals) // 4], 3) if len(vals) >= 4 else round(min(vals), 3),
            "p75": round(sorted(vals)[3 * len(vals) // 4], 3) if len(vals) >= 4 else round(max(vals), 3)}


def rate(vals):
    if not vals:
        return {"n": 0, "rate": None}
    n_true = sum(1 for v in vals if v)
    return {"n": len(vals), "rate": round(n_true / len(vals), 3)}


async def collect(session, path, params=None, key_options=("rank", "pairs")):
    d = await api_get(session, path, params)
    if not d:
        return []
    data = d.get("data") or {}
    for k in key_options:
        if k in data and isinstance(data[k], list):
            return data[k]
    return []


async def main() -> int:
    cookies = load_cookies()
    log.info("loaded %d cookies", len(cookies))

    async with aiohttp.ClientSession(
        cookies=cookies, headers=BROWSER_HEADERS,
    ) as session:

        log.info("== phase 1: pull top-swaps across 1h/6h/24h (recent activity) ==")
        buckets = []
        for tf in ("1h", "6h", "24h"):
            tokens = await collect(
                session, f"/defi/quotation/v1/rank/sol/swaps/{tf}",
                params={"orderby": "swaps", "direction": "desc",
                        "limit": "50", "min_liquidity": "500"},
            )
            log.info("  swaps/%s -> %d tokens", tf, len(tokens))
            buckets.extend((tf, t) for t in tokens)
            await asyncio.sleep(0.8)

        # Additional: sort by history_highest_market_cap directly to catch big runners
        log.info("== phase 2: pull recent new pairs (fresh candidates) ==")
        for tf in ("1h", "6h"):
            pairs = await collect(
                session, f"/defi/quotation/v1/pairs/sol/new_pairs/{tf}",
                params={"limit": "80"}, key_options=("pairs",),
            )
            log.info("  new_pairs/%s -> %d pairs", tf, len(pairs))
            buckets.extend((f"new_{tf}", p) for p in pairs)
            await asyncio.sleep(0.8)

        # Deduplicate by address, keep latest data per token
        seen = {}
        for src, t in buckets:
            f = extract(t)
            addr = f["address"]
            if not addr:
                continue
            f["source_bucket"] = src
            if addr not in seen or f["swaps"] > seen[addr]["swaps"]:
                seen[addr] = f
        features = list(seen.values())

        now = time.time()
        for f in features:
            ts = f["open_timestamp"]
            if ts and ts > 1e12:
                ts = ts / 1000
            f["age_seconds"] = int(now - ts) if ts else None

        # Classify by peak MC achieved
        for f in features:
            f["outcome"] = outcome_class(f)

        counts = Counter(f["outcome"] for f in features)
        log.info("== phase 3: outcome distribution (n=%d unique tokens) ==",
                    len(features))
        for k in ("runner_50x_plus", "runner_20_to_50x", "runner_5_to_20x",
                    "small_pump", "dud"):
            log.info("  %-20s %d", k, counts.get(k, 0))

        # Group and diff
        groups = defaultdict(list)
        for f in features:
            groups[f["outcome"]].append(f)

        # Merge runner classes for cleaner diff
        runners = (groups["runner_50x_plus"] + groups["runner_20_to_50x"] +
                    groups["runner_5_to_20x"])
        duds = groups["dud"] + groups["small_pump"]
        log.info("== phase 4: differential analysis — %d runners vs %d duds ==",
                    len(runners), len(duds))

        # Extract features to compare
        numeric_features = [
            "initial_liquidity_usd", "current_market_cap_usd",
            "peak_market_cap_usd", "holder_count",
            "top_10_holder_rate", "dev_team_hold_rate", "burn_ratio",
            "dev_token_burn_ratio", "swaps", "buys", "sells", "volume_usd",
            "hot_level", "age_seconds",
            "cto_flag", "twitter_change_flag", "twitter_rename_count",
            "twitter_del_post_token_count",
        ]
        bool_features = [
            "renounced_mint", "renounced_freeze", "is_wash_trading",
            "is_show_alert", "creator_closed",
        ]
        has_social = ["twitter", "website", "telegram"]

        diff = {"numeric": {}, "bool_rates": {}, "social_rates": {},
                "categorical": {}}

        for feat in numeric_features:
            diff["numeric"][feat] = {
                "runners": stat([f[feat] for f in runners]),
                "duds": stat([f[feat] for f in duds]),
                "all_50x": stat([f[feat] for f in groups["runner_50x_plus"]]),
                "all_20_50x": stat([f[feat] for f in groups["runner_20_to_50x"]]),
            }
        for feat in bool_features:
            diff["bool_rates"][feat] = {
                "runners": rate([f[feat] for f in runners]),
                "duds": rate([f[feat] for f in duds]),
                "all_50x": rate([f[feat] for f in groups["runner_50x_plus"]]),
                "all_20_50x": rate([f[feat] for f in groups["runner_20_to_50x"]]),
            }
        for feat in has_social:
            diff["social_rates"][f"has_{feat}"] = {
                "runners": rate([bool(f[feat]) for f in runners]),
                "duds": rate([bool(f[feat]) for f in duds]),
                "all_50x": rate([bool(f[feat]) for f in groups["runner_50x_plus"]]),
                "all_20_50x": rate([bool(f[feat]) for f in groups["runner_20_to_50x"]]),
            }

        # Categorical: launchpad breakdown per group
        for cat_feat in ("launchpad", "creator_token_status", "burn_status",
                          "launchpad_platform"):
            diff["categorical"][cat_feat] = {
                "runners": dict(Counter(f[cat_feat] for f in runners).most_common(6)),
                "duds": dict(Counter(f[cat_feat] for f in duds).most_common(6)),
            }

        # Bundler clustering: how often does fund_from_address appear multiple times?
        fund_counter_runners = Counter(f["fund_from_address"] for f in runners
                                          if f["fund_from_address"])
        fund_counter_duds = Counter(f["fund_from_address"] for f in duds
                                       if f["fund_from_address"])
        creator_counter_runners = Counter(f["creator"] for f in runners
                                             if f["creator"])
        creator_counter_duds = Counter(f["creator"] for f in duds
                                          if f["creator"])
        diff["clustering"] = {
            "runners_fund_sources_reused_2plus": sum(
                1 for c in fund_counter_runners.values() if c >= 2
            ),
            "duds_fund_sources_reused_2plus": sum(
                1 for c in fund_counter_duds.values() if c >= 2
            ),
            "runners_creators_reused_2plus": sum(
                1 for c in creator_counter_runners.values() if c >= 2
            ),
            "duds_creators_reused_2plus": sum(
                1 for c in creator_counter_duds.values() if c >= 2
            ),
            "top_runner_funders": dict(fund_counter_runners.most_common(5)),
            "top_dud_funders": dict(fund_counter_duds.most_common(5)),
        }

        # Save
        output = {
            "generated_at": int(now),
            "unique_tokens": len(features),
            "outcome_distribution": dict(counts),
            "differential": diff,
            "runners_50x_sample": groups["runner_50x_plus"][:15],
            "runners_20_50x_sample": groups["runner_20_to_50x"][:15],
            "runners_5_20x_sample": groups["runner_5_to_20x"][:10],
            "duds_sample": duds[:15],
        }
        OUTPUT_PATH.write_text(json.dumps(output, indent=2, default=str))
        log.info("wrote analysis to %s", OUTPUT_PATH)

        # Print the signature
        print("\n" + "=" * 76)
        print(" LAUNCH-TIME SIGNATURE: RUNNERS vs DUDS ")
        print("=" * 76)
        print(f"Runners (peak MC >= $30k): {len(runners)}")
        print(f"Duds    (peak MC <  $10k): {len(duds)}")
        print("-" * 76)
        print(f"{'Feature':<32} {'Runners':>18} {'Duds':>18}")
        print("-" * 76)
        for feat in ("holder_count", "top_10_holder_rate", "dev_team_hold_rate",
                      "burn_ratio", "hot_level", "swaps",
                      "buys", "volume_usd"):
            r_med = diff["numeric"][feat]["runners"].get("median", "n/a")
            d_med = diff["numeric"][feat]["duds"].get("median", "n/a")
            print(f"{feat:<32} {str(r_med):>18} {str(d_med):>18}")
        print("-" * 76)
        for feat in bool_features:
            r_rate = diff["bool_rates"][feat]["runners"].get("rate")
            d_rate = diff["bool_rates"][feat]["duds"].get("rate")
            print(f"{feat:<32} {str(r_rate):>18} {str(d_rate):>18}")
        print("-" * 76)
        for feat in has_social:
            r_rate = diff["social_rates"][f"has_{feat}"]["runners"].get("rate")
            d_rate = diff["social_rates"][f"has_{feat}"]["duds"].get("rate")
            print(f"has_{feat:<28} {str(r_rate):>18} {str(d_rate):>18}")
        print("=" * 76)
        return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
