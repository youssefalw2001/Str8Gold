# Controlled Critical-Impact Research Guide

This guide is for authorized testing with researcher-owned accounts, wallets, and disposable objects only.

## Priority classes

1. Session persistence or account takeover
   - old access or refresh material survives logout, device removal, or another real revocation boundary;
   - the resulting access remains usable on a harmless caller-scoped endpoint.

2. Transaction-authority confusion
   - authority created for controlled Wallet A authorizes controlled Wallet B without Wallet B approval;
   - confirmation requires a program-approved observable effect, not merely a quote or unsigned transaction.

3. Cross-account state change
   - controlled Account A changes the exact disposable object owned by controlled Account B;
   - Account B verifies persistence in a fresh session.

4. Fund-impact path
   - only reversible, zero-value, or explicitly program-approved actions may be used;
   - never broadcast or move real funds merely to prove impact.

## Confirmation gates

Do not confirm a finding from HTTP 200, application code 0, an unsigned transaction, a quote, a builder response, or a downstream error alone.

A legitimate owner baseline must succeed first. Stop immediately if the target account, wallet, credential, signature, or object is not exclusively controlled by the researcher.

## Evidence format

Store only redacted structural evidence:

- method and path;
- request field names;
- HTTP status and application code;
- response shape;
- controlled account and session labels;
- before/after state and fresh-session verification.

Never commit tokens, cookies, private keys, signatures, OAuth values, wallet identifiers, or personal identifiers.
