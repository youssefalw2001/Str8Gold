from __future__ import annotations

import importlib


PACKAGES = ["sentinelscan", "keyhunter", "meridian"]
CLI_MODULES = [f"{package}.cli" for package in PACKAGES]


def test_core_packages_import() -> None:
    for package in PACKAGES:
        importlib.import_module(package)


def test_core_cli_modules_import() -> None:
    for module in CLI_MODULES:
        importlib.import_module(module)
