# GMGN Behavioral Twin

This package turns browser-visible contracts and redacted, researcher-owned HAR captures into a high-confidence behavioral model. It is designed to eliminate circular mock reasoning and false-positive authorization verdicts.

## Safety boundary

- Offline ingestion only. The package does not send production requests.
- Captures must involve only accounts and wallets owned by the researcher.
- Authorization, cookies, route keys, JWTs, wallet addresses, user IDs, device IDs, transaction IDs, signatures and nonces are redacted before output.
- A mock result is never production evidence.

## Confidence levels

- `observed_production`: directly present in a redacted production capture.
- `inferred_frontend`: reconstructed from shipped browser JavaScript.
- `inferred_response`: inferred from a production response without proving state.
- `hypothetical`: proposed behavior awaiting confirmation.
- `synthetic_test_only`: behavior present only in the local mock.

## Import a HAR

Export a HAR from a clean browser profile that contains only one controlled account session, then run:

```bash
python -m research.gmgn.twin.har_importer capture.har \
  --out research/gmgn/recon_output/capture.redacted.json
```

Review the output before sharing it. Keep the original HAR outside Git.

## Learn endpoint contracts

`ContractRegistry` groups redacted observations by method and path and records:

- observed request and response shapes;
- status-code buckets;
- query keys;
- authentication and content-type presence;
- observation counts and source identifiers.

Fields absent from one observation are marked optional. The registry never assumes an observed field is universally required.

```python
from research.gmgn.twin.contract_registry import ContractRegistry

registry = ContractRegistry()
registry.ingest(redacted_records)
contract_document = registry.to_dict()
```

## Capture and compare state

`StateSnapshot` removes volatile timing and trace fields before comparison. Use snapshots from both accounts:

1. before the controlled request;
2. immediately afterward;
3. after a fresh login/session.

`persisted_changes()` returns only changes that remain visible in the fresh session. This is the standard required for a persistent-state verdict.

## Strict verdict policy

The verdict engine requires positive proof of:

1. distinct account identities;
2. isolated browser sessions/cookie jars;
3. wallet ownership for both controlled accounts;
4. a working legitimate-owner baseline;
5. an observable unauthorized read, write or persistent state transition.

These are **not** sufficient confirmation by themselves:

- HTTP 200;
- outer `code: 0` with an inner failure;
- a transaction-construction error;
- an issued order ID without persistent state;
- an unsigned transaction;
- a response code different from one assumed hardened code.

`differential_runner.evaluate()` converts redacted baseline, cross-account, and snapshot evidence into the shared conservative verdict model. It never sends network traffic.

## Run tests

```bash
pytest -q tests/test_gmgn_twin.py tests/test_gmgn_twin_milestone2.py
```

## Next integration milestone

- add a CLI that converts imported HAR records directly into a versioned contract document;
- add browser-bundle AST extraction and merge frontend-inferred contracts without upgrading their confidence;
- adapt the existing controlled live harnesses to emit `StateSnapshot` records;
- build a local state-machine server from observed contracts and explicitly labelled synthetic behavior.
