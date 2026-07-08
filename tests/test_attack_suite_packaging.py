from __future__ import annotations

import importlib


PACKAGES = [
    "sentinelscan",
    "keyhunter",
    "meridian",
    "commonkit",
    "wraith",
    "deadlock",
    "greed",
    "siphon",
    "voucher",
    "phantom",
]

CLI_MODULES = [f"{package}.cli" for package in PACKAGES if package != "commonkit"]


def test_all_top_level_packages_import() -> None:
    for package in PACKAGES:
        importlib.import_module(package)


def test_all_cli_modules_import() -> None:
    for module in CLI_MODULES:
        importlib.import_module(module)


def test_deadlock_h2_dependency_available() -> None:
    importlib.import_module("h2.connection")
