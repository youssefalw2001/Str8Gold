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

## Strict verdict policy

The verdict engine requires positive proof of:

1. distinct account identities;
2. wallet ownership for both controlled accounts;
3. a working legitimate-owner baseline;
4. an observable unauthorized read, write or persistent state transition.

These are **not** sufficient confirmation by themselves:

- HTTP 200;
- outer `code: 0` with an inner failure;
- a transaction-construction error;
- an issued order ID without persistent state;
- an unsigned transaction;
- a response code different from one assumed hardened code.

## Run tests

```bash
pytest -q tests/test_gmgn_twin.py
```

## Next integration milestone

The next step is to feed redacted records into a contract registry and replay them against a local state-machine twin. Every generated behavior will carry its confidence label and source hash so synthetic assumptions cannot be reported as live findings.
