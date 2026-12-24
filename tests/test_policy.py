"""Policy tests: default deny plus the two-stage (pre / post) code checks."""

from __future__ import annotations

import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from vaultbroker.config import HARD_BLOCKED_TYPES  # noqa: E402
from vaultbroker.policy import (  # noqa: E402
    REASON_AGENT_ONLY,
    REASON_ALIAS_UNKNOWN,
    REASON_BLOCKED_FOLDER,
    REASON_BLOCKED_TYPE,
    REASON_EXPIRED,
    REASON_FIELD_NOT_ALLOWED,
    REASON_INVALID_ALIAS,
    REASON_SSH_PLAINTEXT,
    Policy,
    PolicyDenied,
)
from vaultbroker.providers.base import Item  # noqa: E402


def item(type_: int = 1, folder_id: str | None = None) -> Item:
    return Item(id="i-1", name="n", type=type_, folder_id=folder_id, fields={"password": "value"})


class DefaultDenyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = Policy.from_dict(
            {"entries": [{"alias": "api/known", "item_id": "1", "tier": "read"}]},
            blocked_folder_ids=["blocked-folder"],
        )

    def test_unknown_alias_is_denied(self) -> None:
        with self.assertRaises(PolicyDenied) as ctx:
            self.policy.get("api/never-listed")
        self.assertEqual(ctx.exception.reason, REASON_ALIAS_UNKNOWN)

    def test_empty_allowlist_denies_everything(self) -> None:
        policy = Policy.from_dict({"entries": []})
        with self.assertRaises(PolicyDenied):
            policy.get("api/known")

    def test_invalid_alias_string_is_denied(self) -> None:
        with self.assertRaises(PolicyDenied) as ctx:
            self.policy.get("api/) drop table")
        self.assertEqual(ctx.exception.reason, REASON_INVALID_ALIAS)

    def test_known_alias_resolves_to_its_item(self) -> None:
        entry = self.policy.get("api/known")
        self.assertEqual(entry.item_id, "1")
        self.assertEqual(entry.tier, "read")

    def test_duplicate_alias_is_rejected_at_load(self) -> None:
        with self.assertRaises(ValueError):
            Policy.from_dict(
                {"entries": [{"alias": "a/b", "item_id": "1"}, {"alias": "a/b", "item_id": "2"}]}
            )

    def test_entry_without_item_id_is_rejected_at_load(self) -> None:
        with self.assertRaises(ValueError):
            Policy.from_dict({"entries": [{"alias": "a/b"}]})


class PreCheckTests(unittest.TestCase):
    def test_agent_only_is_denied(self) -> None:
        policy = Policy.from_dict({"entries": [{"alias": "db/root", "item_id": "1", "agent_only": True}]})
        entry = policy.get("db/root")
        with self.assertRaises(PolicyDenied) as ctx:
            policy.check_pre(entry)
        self.assertEqual(ctx.exception.reason, REASON_AGENT_ONLY)

    def test_ssh_alias_prefix_is_denied(self) -> None:
        policy = Policy.from_dict({"entries": [{"alias": "ssh/host", "item_id": "1"}]})
        entry = policy.get("ssh/host")
        with self.assertRaises(PolicyDenied) as ctx:
            policy.check_pre(entry)
        self.assertEqual(ctx.exception.reason, REASON_SSH_PLAINTEXT)

    def test_expired_alias_is_denied(self) -> None:
        policy = Policy.from_dict(
            {"entries": [{"alias": "api/old", "item_id": "1", "expires_at": "2001-01-01"}]}
        )
        entry = policy.get("api/old")
        with self.assertRaises(PolicyDenied) as ctx:
            policy.check_pre(entry)
        self.assertEqual(ctx.exception.reason, REASON_EXPIRED)

    def test_alias_valid_until_a_future_date(self) -> None:
        future = (datetime.now(timezone.utc) + timedelta(days=30)).strftime("%Y-%m-%d")
        policy = Policy.from_dict({"entries": [{"alias": "api/new", "item_id": "1", "expires_at": future}]})
        policy.check_pre(policy.get("api/new"))  # must not raise

    def test_field_must_be_on_the_allow_list(self) -> None:
        policy = Policy.from_dict(
            {"entries": [{"alias": "api/x", "item_id": "1", "allowed_fields": ["password"]}]}
        )
        entry = policy.get("api/x")
        policy.check_field(entry, "password")
        with self.assertRaises(PolicyDenied) as ctx:
            policy.check_field(entry, "notes")
        self.assertEqual(ctx.exception.reason, REASON_FIELD_NOT_ALLOWED)

    def test_resolve_field_falls_back_to_the_only_allowed_field(self) -> None:
        policy = Policy.from_dict(
            {"entries": [{"alias": "api/y", "item_id": "1", "allowed_fields": ["token"]}]}
        )
        entry = policy.get("api/y")
        self.assertEqual(policy.resolve_field(entry, None), "token")

    def test_rotation_overdue_flag(self) -> None:
        old = (datetime.now(timezone.utc) - timedelta(days=200)).strftime("%Y-%m-%d")
        policy = Policy.from_dict(
            {"entries": [{"alias": "api/rot", "item_id": "1", "rotate_days": 90, "last_rotated": old}]}
        )
        self.assertTrue(policy.rotation_overdue(policy.get("api/rot")))

        recent = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        policy = Policy.from_dict(
            {"entries": [{"alias": "api/rot", "item_id": "1", "rotate_days": 90, "last_rotated": recent}]}
        )
        self.assertFalse(policy.rotation_overdue(policy.get("api/rot")))


class PostCheckTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = Policy.from_dict({"entries": []}, blocked_folder_ids=["blocked-folder"])

    def test_hardcoded_blocked_types_are_3_and_4(self) -> None:
        self.assertEqual(set(HARD_BLOCKED_TYPES), {3, 4})

    def test_card_and_identity_items_are_denied(self) -> None:
        for blocked in (3, 4):
            with self.assertRaises(PolicyDenied) as ctx:
                self.policy.check_post(item(type_=blocked))
            self.assertEqual(ctx.exception.reason, REASON_BLOCKED_TYPE, msg=f"type {blocked}")

    def test_ssh_key_item_is_denied_even_without_agent_only(self) -> None:
        with self.assertRaises(PolicyDenied) as ctx:
            self.policy.check_post(item(type_=5))
        self.assertEqual(ctx.exception.reason, REASON_SSH_PLAINTEXT)

    def test_item_in_a_blocked_folder_is_denied(self) -> None:
        with self.assertRaises(PolicyDenied) as ctx:
            self.policy.check_post(item(type_=1, folder_id="blocked-folder"))
        self.assertEqual(ctx.exception.reason, REASON_BLOCKED_FOLDER)

    def test_login_item_in_a_normal_folder_passes(self) -> None:
        self.policy.check_post(item(type_=1, folder_id="folder-demo"))

    def test_config_can_only_add_blocked_types_never_remove(self) -> None:
        policy = Policy.from_dict({"entries": []}, blocked_types=[7])
        self.assertTrue({3, 4, 7}.issubset(policy.blocked_types))
        with self.assertRaises(PolicyDenied):
            policy.check_post(item(type_=7))
        with self.assertRaises(PolicyDenied):
            policy.check_post(item(type_=3))


class LoadingTests(unittest.TestCase):
    def test_load_allowlist_from_disk(self) -> None:
        import tempfile

        from vaultbroker.policy import load_allowlist

        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp = Path(tmp_dir) / "allowlist.json"
            tmp.write_text('{"version":1,"entries":[{"alias":"api/a","item_id":"9"}]}', encoding="utf-8")
            policy = load_allowlist(tmp, blocked_folder_ids=["blocked-folder"])
            self.assertEqual(len(policy), 1)
            self.assertEqual(policy.get("api/a").item_id, "9")

    def test_demo_allowlist_is_default_deny(self) -> None:
        from vaultbroker.policy import demo_allowlist

        policy = demo_allowlist()
        self.assertGreaterEqual(len(policy), 4)
        with self.assertRaises(PolicyDenied):
            policy.get("api/not-in-demo")


if __name__ == "__main__":
    unittest.main()
