"""Clean-room and symbolic rule validation tests for Second Sight."""

from __future__ import annotations

import json
from pathlib import Path
import re
import unittest


REPO = Path(__file__).resolve().parents[1]
RULES = REPO / "g3_sd_os" / "cold_state_rules.json"
SKIP_DIRS = {".git", "__pycache__", "work", "extracted", ".venv"}

# Standard GPT partition type GUIDs and retail stock /vendor ext4 UUID (build 35808)
ALLOWED_UUIDS = {
    "57f8f4bc-abf4-655f-bf67-946fc0f9f25b",  # stock /vendor ext4 UUID
    "0fc63daf-8483-4772-8e79-3d69d8477de4",  # GPT Linux filesystem type
    "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7",  # GPT Microsoft Basic Data type
}

UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.IGNORECASE)
HOST_PATH_RE = re.compile(r"(?:[A-Za-z]:[/\\]Users[/\\]|/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/)")


class CleanRoomTests(unittest.TestCase):
    def test_cold_state_rules_are_purely_symbolic(self) -> None:
        doc = json.loads(RULES.read_text(encoding="utf-8"))
        self.assertEqual(doc["rule_count"], len(doc["rules"]))
        allowed_ops = {"zero", "self_list", "sym_ptr", "rodata_str", "fill", "u8", "u32", "u64"}
        for rule in doc["rules"]:
            self.assertIn(rule["op"], allowed_ops)
            self.assertIsInstance(rule["symbol"], str)
            self.assertIsInstance(rule["field_offset"], int)
            self.assertNotIn("bytes", rule)
            self.assertNotIn("raw", rule)

    def test_no_binary_or_proprietary_blobs_tracked(self) -> None:
        forbidden_ext = {".img", ".bin", ".dtb", ".so", ".ko", ".fw", ".cpio", ".gz", ".exe"}
        for path in REPO.rglob("*"):
            if any(part in SKIP_DIRS for part in path.parts):
                continue
            if path.is_file():
                self.assertNotIn(path.suffix.lower(), forbidden_ext, f"Unexpected binary artifact: {path}")

    def test_no_hardcoded_private_uuids_or_host_paths(self) -> None:
        for path in REPO.rglob("*"):
            if any(part in SKIP_DIRS for part in path.parts) or not path.is_file():
                continue
            if path.name == "test_clean_room.py":
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            self.assertIsNone(HOST_PATH_RE.search(text), f"Found hardcoded host user path in {path}")
            for match in UUID_RE.findall(text):
                self.assertIn(match.lower(), ALLOWED_UUIDS, f"Unexpected hardcoded UUID {match!r} in {path}")

    def test_default_splash_decodes_cleanly(self) -> None:
        from g3_sd_os.splash import SPLASH_BYTES, load_splash_logo

        blob, label = load_splash_logo("default", REPO)
        self.assertEqual(label, "second-sight-default")
        self.assertEqual(len(blob), SPLASH_BYTES)
        self.assertEqual(blob[:4], b"\x00\x00\x00\xff")  # pure black top-left corner
        self.assertIn(b"\xff\xff\xff\xff", blob)  # white logo pixels present


if __name__ == "__main__":
    unittest.main()
