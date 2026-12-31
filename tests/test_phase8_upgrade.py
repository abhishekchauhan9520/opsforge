"""Upgrade and migration verification tests."""

from core.upgrade import verify_upgrade


def test_upgrade_requires_migration_replay() -> None:
    current = verify_upgrade("0.1.0", "0.1.0")
    assert current.compatible is True
    assert current.migration_required is False

    upgrade = verify_upgrade("0.1.0", "0.2.0")
    assert upgrade.compatible is True
    assert upgrade.migration_required is True
