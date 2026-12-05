"""Regression tests for SP (Safengine/Shielden), Virbox, renamed VMP, and OLLVM rules."""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'worker'))

import packer_rules  # noqa: E402
import feature_rules  # noqa: E402
import rule_match  # noqa: E402


class ProtectorRulesTests(unittest.TestCase):
    def test_sp_and_virbox_section_names_and_markers(self):
        self.assertEqual(packer_rules.SECTION_NAMES['.sedata'][0], 'Safengine/Shielden')
        self.assertEqual(packer_rules.SECTION_NAMES['.sforce'][0], 'Safengine/Shielden')
        self.assertEqual(packer_rules.SECTION_NAMES['.virbox'][0], 'Virbox Protector')
        marker_names = {name for _, name, _ in packer_rules.MARKERS}
        self.assertIn('Safengine/Shielden', marker_names)
        self.assertIn('Virbox Protector', marker_names)

    def test_builtin_rules_detect_sp_vmp_stub_and_ollvm(self):
        def scan(buf):
            compiled = rule_match.compile_rules(feature_rules.RULES_SOURCE, origin='builtin')
            compiled.feed(buf, 0x1000, '.text', 0)
            return {m['rule'] for m in compiled.result(len(buf))['matches']}
        self.assertIn('safengine_shielden', scan(b'\x00.sedata\x00Safengine Shielden'))
        self.assertIn('virbox_protector', scan(b'\x00.virbox\x00VirboxProtector'))
        self.assertIn('vmp_renamed_stub', scan(b'\x9c\x50\x51\x52\x53\x55\x56\x57\x48\x89\xe5'))
        self.assertIn('ollvm_obfuscation_markers', scan(b'clang version 15.0 (Obfuscator-LLVM)'))
        self.assertIn('confuserex_dotnet', scan(b'ConfuserEx v1.0.0'))


if __name__ == '__main__':
    unittest.main(verbosity=2)
