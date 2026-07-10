"""Second-pass analysis: filter to tokens with real activity, then find the
true differentiator between 50x runners and 'started-but-died' tokens.
"""
from __future__ import annotations

import json
import statistics
from collections import Counter
from pathlib import Path


DATA = json.loads((Path(__file__).parent / "analysis.json").read_text())


def median(xs, default=0):
    xs = [x for x in xs if isinstance(x, (int, float))]
    return round(statistics.median(xs), 3) if xs else default


def pct(xs):
    xs = [x for x in xs if isinstance(x, bool) or x in (0, 1)]
    if not xs: return 0.0
    return round(sum(1 for x in xs if x) / len(xs) * 100, 1)


runners_50x = DATA["runners_50x_sample"]
runners_20_50x = DATA["runners_20_50x_sample"]
runners_5_20x = DATA["runners_5_20x_sample"]
duds = DATA["duds_sample"]

# Filter duds to ones that AT LEAST started trading (>= 20 holders)
active_duds = [d for d in duds if d.get("holder_count", 0) >= 20]

print("=" * 78)
print(" FILTERED ANALYSIS — only tokens with real trading activity ")
print("=" * 78)
print(f"50x+ runners in sample:      {len(runners_50x)}  (median peak MC: "
      f"${median([r['peak_market_cap_usd'] for r in runners_50x]):,.0f})")
print(f"20-50x runners in sample:    {len(runners_20_50x)}")
print(f"5-20x runners in sample:     {len(runners_5_20x)}")
print(f"active duds in sample:       {len(active_duds)} "
      f"(holders >= 20, peak MC < 10k)")
print()

def profile(tokens, label):
    if not tokens:
        return
    print(f"\n=== PROFILE: {label} (n={len(tokens)}) ===")
    print(f"  Peak MC median:       ${median([t['peak_market_cap_usd'] for t in tokens]):>12,.0f}")
    print(f"  Current MC median:    ${median([t['current_market_cap_usd'] for t in tokens]):>12,.0f}")
    print(f"  Initial LP median:    ${median([t['initial_liquidity_usd'] for t in tokens]):>12,.0f}")
    print(f"  Age (hours) median:    {(median([t['age_seconds'] or 0 for t in tokens]) / 3600):>12,.1f}")
    print(f"  Holder count median:   {median([t['holder_count'] for t in tokens]):>12,.0f}")
    print(f"  Top-10 concentration:  {median([t['top_10_holder_rate'] for t in tokens]):>12.3f}")
    print(f"  Dev team hold rate:    {median([t['dev_team_hold_rate'] for t in tokens]):>12.4f}")
    print(f"  Burn ratio median:     {median([t['burn_ratio'] for t in tokens]):>12.3f}")
    print(f"  Swaps median:          {median([t['swaps'] for t in tokens]):>12,.0f}")
    print(f"  Volume USD median:     ${median([t['volume_usd'] for t in tokens]):>12,.0f}")
    print(f"  Buys/Sells median:     "
          f"{median([t['buys'] for t in tokens]):>6,.0f} / "
          f"{median([t['sells'] for t in tokens]):>6,.0f}")
    print()
    print(f"  Renounced mint:      {pct([t['renounced_mint'] for t in tokens])}%")
    print(f"  Renounced freeze:    {pct([t['renounced_freeze'] for t in tokens])}%")
    print(f"  Creator closed:      {pct([t['creator_closed'] for t in tokens])}%")
    print(f"  Has Twitter:         {pct([bool(t['twitter']) for t in tokens])}%")
    print(f"  Has Website:         {pct([bool(t['website']) for t in tokens])}%")
    print(f"  Has Telegram:        {pct([bool(t['telegram']) for t in tokens])}%")
    print(f"  Is wash trading:     {pct([t['is_wash_trading'] for t in tokens])}%")
    print(f"  Twitter renamed:     {pct([bool(t.get('twitter_rename_count', 0)) for t in tokens])}%")

    lp_counts = Counter(t["launchpad_platform"] for t in tokens if t.get("launchpad_platform"))
    print(f"  Launchpads:          {dict(lp_counts.most_common(4))}")

    status_counts = Counter(t["creator_token_status"] for t in tokens if t.get("creator_token_status"))
    print(f"  Creator token state: {dict(status_counts.most_common(4))}")


profile(runners_50x, "RUNNERS 50x+ (peak MC >= $250k)")
profile(runners_20_50x, "RUNNERS 20-50x (peak MC $100k-$250k)")
profile(runners_5_20x, "RUNNERS 5-20x (peak MC $30k-$100k)")
profile(active_duds, "ACTIVE DUDS (had activity, died under $10k)")

# --- Show a few actual 50x runners for pattern recognition
print("\n" + "=" * 78)
print(" ACTUAL 50x RUNNERS — top 8 by peak MC ")
print("=" * 78)
sorted_50x = sorted(runners_50x, key=lambda x: -x["peak_market_cap_usd"])
for r in sorted_50x[:8]:
    age_h = (r["age_seconds"] or 0) / 3600
    print(f"\n  {r['symbol']:>10}  {r['name'][:22]:<22}  "
          f"peak: ${r['peak_market_cap_usd']:>10,.0f}  "
          f"age: {age_h:>5,.1f}h")
    print(f"     addr:       {r['address']}")
    print(f"     holders:    {r['holder_count']:>6,.0f}   "
          f"top10:  {r['top_10_holder_rate']:.3f}   "
          f"burn:  {r['burn_ratio']:.2f}")
    print(f"     mint_off:   {r['renounced_mint']}   "
          f"freeze_off: {r['renounced_freeze']}   "
          f"lp:  ${r['initial_liquidity_usd']:,.0f}")
    print(f"     twitter:    {r['twitter'] or 'NONE'}")
    print(f"     lp_pad:     {r['launchpad_platform']}")


# --- Bundle clustering: same funder across multiple tokens
print("\n" + "=" * 78)
print(" BUNDLER OPERATOR SIGNAL — funders that seeded multiple tokens ")
print("=" * 78)
clust = DATA["differential"]["clustering"]
print(f"  Runners with reused funder addresses (2+):  "
      f"{clust['runners_fund_sources_reused_2plus']}")
print(f"  Duds with reused funder addresses (2+):     "
      f"{clust['duds_fund_sources_reused_2plus']}")
print(f"  Runners with reused CREATOR addresses:      "
      f"{clust['runners_creators_reused_2plus']}")
print(f"  Duds with reused CREATOR addresses:         "
      f"{clust['duds_creators_reused_2plus']}")
print()
print(f"  Top-5 recurring funders on RUNNERS:")
for addr, count in list(clust["top_runner_funders"].items())[:5]:
    print(f"    {addr}  seeded {count} runners")
print(f"  Top-5 recurring funders on DUDS:")
for addr, count in list(clust["top_dud_funders"].items())[:5]:
    print(f"    {addr}  seeded {count} duds")
