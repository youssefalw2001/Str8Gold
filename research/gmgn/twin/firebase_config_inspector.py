"""Static structural analysis of a Firebase Web SDK config.

Firebase web app configurations are public by design -- they're shipped
in the frontend JS bundle so browsers can initialize the SDK. Security
depends on Firebase Security Rules (Firestore, Realtime Database,
Storage) and Auth-required Callable Functions, not on the config
values themselves.

This module reads a config JSON, produces a structural map, and lists
common misconfiguration indicator classes that would deserve testing
inside a program-authorized bounty scope -- always through a
controlled test account inside the target's Firebase project, always
under attestation. It never probes network endpoints, never issues
Firebase API calls, and never encodes a payload.

Intended workflow when scope permits:

1. Extract the Web SDK config from the shipped frontend bundle.
2. Feed it to :func:`analyze` -- structural summary + indicator list.
3. Create a controlled Firebase test account in the target's project
   (only if authorized) and run controlled reads/writes against
   Firestore/RTDB/Storage from that account under attestation.
4. Package results into the framework's verdict logic.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping


DEFAULT_AUTH_DOMAIN_SUFFIX = ".firebaseapp.com"
DEFAULT_STORAGE_SUFFIX = ".appspot.com"
DEFAULT_DATABASE_SUFFIX_US = ".firebaseio.com"
DEFAULT_DATABASE_SUFFIX_REGIONAL = ".firebasedatabase.app"


@dataclass(frozen=True)
class FirebaseConfig:
    api_key_present: bool
    api_key_prefix: str  # first 8 chars only, for provenance -- never full key
    project_id: str
    auth_domain: str
    database_url: str
    storage_bucket: str
    messaging_sender_id: str
    app_id: str
    measurement_id: str
    extra_keys: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "api_key_present": self.api_key_present,
            "api_key_prefix": self.api_key_prefix,
            "project_id": self.project_id,
            "auth_domain": self.auth_domain,
            "database_url": self.database_url,
            "storage_bucket": self.storage_bucket,
            "messaging_sender_id": self.messaging_sender_id,
            "app_id": self.app_id,
            "measurement_id": self.measurement_id,
            "extra_keys": list(self.extra_keys),
        }


@dataclass(frozen=True)
class ConfigAssessment:
    config: FirebaseConfig
    surface_hints: tuple[str, ...]
    indicators: tuple[str, ...]
    controlled_tests: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "config": self.config.to_dict(),
            "surface_hints": list(self.surface_hints),
            "indicators": list(self.indicators),
            "controlled_tests": list(self.controlled_tests),
            "note": (
                "Structural analysis only. Any misconfiguration indicator listed "
                "here is a hypothesis: it must be validated using a controlled "
                "Firebase test account inside the target's project, under bounty "
                "program authorization and typed attestation. This module never "
                "issues Firebase API calls."
            ),
        }


_KNOWN_KEYS = {
    "apiKey",
    "authDomain",
    "databaseURL",
    "projectId",
    "storageBucket",
    "messagingSenderId",
    "appId",
    "measurementId",
}


def read_config(payload: Mapping[str, Any] | Path | str) -> FirebaseConfig:
    """Normalize a Firebase Web SDK config into :class:`FirebaseConfig`.

    Accepts a dict, a :class:`Path`, or a string path to a JSON file.
    Missing keys are represented as empty strings so the assessor can
    reason about presence uniformly.
    """
    if isinstance(payload, (str, Path)):
        payload = json.loads(Path(payload).read_text(encoding="utf-8"))
    if not isinstance(payload, Mapping):
        raise TypeError("firebase config payload must be a Mapping, Path, or path string")

    api_key = str(payload.get("apiKey") or "")
    extra = tuple(sorted(set(str(k) for k in payload.keys()) - _KNOWN_KEYS))

    return FirebaseConfig(
        api_key_present=bool(api_key),
        api_key_prefix=api_key[:8] if api_key else "",
        project_id=str(payload.get("projectId") or ""),
        auth_domain=str(payload.get("authDomain") or ""),
        database_url=str(payload.get("databaseURL") or ""),
        storage_bucket=str(payload.get("storageBucket") or ""),
        messaging_sender_id=str(payload.get("messagingSenderId") or ""),
        app_id=str(payload.get("appId") or ""),
        measurement_id=str(payload.get("measurementId") or ""),
        extra_keys=extra,
    )


def analyze(payload: Mapping[str, Any] | Path | str) -> ConfigAssessment:
    """Return a structural map and misconfig-indicator hypotheses."""
    config = read_config(payload)

    surface_hints: list[str] = []
    indicators: list[str] = []
    controlled_tests: list[str] = []

    if config.project_id:
        surface_hints.append(
            f"Firebase project identifier is '{config.project_id}'. All Firebase "
            "API surface (Auth, Firestore, Realtime Database, Storage, Callable "
            "Functions) is scoped to this project."
        )

    if config.auth_domain:
        surface_hints.append(f"Auth domain: {config.auth_domain}.")
        if config.auth_domain.endswith(DEFAULT_AUTH_DOMAIN_SUFFIX):
            indicators.append(
                "Auth domain uses the default *.firebaseapp.com. Not a bug on "
                "its own, but a signal the deploy uses Firebase-hosted auth "
                "handlers with default CORS."
            )

    if config.database_url:
        surface_hints.append(f"Realtime Database URL: {config.database_url}.")
        if (
            config.database_url.endswith(DEFAULT_DATABASE_SUFFIX_US)
            or config.database_url.endswith(DEFAULT_DATABASE_SUFFIX_REGIONAL)
        ):
            indicators.append(
                "Realtime Database is a Firebase-hosted instance. Common "
                "misconfig class: overly permissive Security Rules "
                "({\".read\": true} / {\".write\": true}). Under program "
                "authorization, verify from a controlled account only."
            )
            controlled_tests.append(
                "From a controlled Firebase auth account inside the target "
                "project, attempt an authenticated GET on '/.json' at the "
                "Realtime Database URL and record the response. Never as a "
                "third-party account. Never anonymously in a way that leaves "
                "cleanup ambiguous."
            )

    if config.storage_bucket:
        surface_hints.append(f"Storage bucket: {config.storage_bucket}.")
        if config.storage_bucket.endswith(DEFAULT_STORAGE_SUFFIX):
            indicators.append(
                "Storage bucket uses default *.appspot.com naming. Common "
                "misconfig class: allow list/read on unauthenticated Storage "
                "paths. Under program authorization, list only from a "
                "controlled account and stop before downloading third-party "
                "content."
            )

    if config.messaging_sender_id or config.app_id:
        surface_hints.append(
            "Cloud Messaging / Analytics identifiers are present. These are "
            "provisioning identifiers, not credentials."
        )

    if config.api_key_present:
        indicators.append(
            "Firebase Web API key is present. This is a public identifier by "
            "design; security lives in Security Rules and Auth requirements "
            "on Callable Functions, not in the key. Presence is not a finding."
        )

    if not config.project_id and not config.auth_domain and not config.database_url:
        indicators.append(
            "Config payload has no recognizable Firebase Web SDK keys. Verify "
            "the input is the client-side config JSON and not a service-account "
            "credential -- service-account material must never be committed or "
            "shared."
        )

    if config.extra_keys:
        surface_hints.append(
            "Extra config keys observed (deploy-specific): "
            f"{', '.join(config.extra_keys)}."
        )

    if config.database_url or config.storage_bucket:
        controlled_tests.append(
            "For every reachable surface hypothesis above: two-account "
            "confirmation from inside the target's Firebase project, "
            "attestation-gated, cleanup on the same session. Package the "
            "outcome via verdict_engine.classify()."
        )

    return ConfigAssessment(
        config=config,
        surface_hints=tuple(surface_hints),
        indicators=tuple(indicators),
        controlled_tests=tuple(controlled_tests),
    )
