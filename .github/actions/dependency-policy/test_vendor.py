#!/usr/bin/env python3
import hashlib
import unittest
from pathlib import Path


POLICY = Path(__file__).resolve().parent


class DependencyPolicyVendorTest(unittest.TestCase):
    def test_policy_matches_declared_infrastructure_source(self):
        self.assertEqual(
            (POLICY / "SOURCE").read_text().strip(),
            "InteractionLabs/infrastructure@2deb88fc8bd742d8c1b968dce928a487e71482a6",
        )
        expected = {
            "action.yml": "158f107026bf6c22b9f7b163ce1471e47d7ed97e10666cbe36855f606e793ade",
            "policy.py": "4fa0239889848ba6831f7b3be6174983ec553e9ccc1173681a60e3fd8bef54ba",
            "repository_invariants.py": "b00c007200a73a0aa5ce371157961bd1d05136e25b3c589659d2daa922d19267",
            "resolve_base.py": "3a4ba3d2977290ce9104517e918ef4a8e01489e230f29c2adf43b81cbf119da2",
        }
        for name, digest in expected.items():
            self.assertEqual(hashlib.sha256((POLICY / name).read_bytes()).hexdigest(), digest)


if __name__ == "__main__":
    unittest.main()
