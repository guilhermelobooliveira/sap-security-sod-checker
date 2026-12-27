import csv
import tempfile
import unittest
from pathlib import Path

from sod_checker import InputError, analyze, load_inputs, render_markdown


class SodCheckerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.assignments = self.root / "assignments.csv"
        self.role_permissions = self.root / "role_permissions.csv"
        self.rules = self.root / "rules.csv"
        self._write(self.assignments, ["user_id", "role_id"], [
            ["U1", "REQUEST"], ["U1", "APPROVE"], ["U2", "REQUEST"],
        ])
        self._write(self.role_permissions, ["role_id", "permission_id"], [
            ["REQUEST", "DOC-CREATE"], ["APPROVE", "PAYMENT-RELEASE"],
        ])
        self._write(self.rules, ["rule_id", "permission_a", "permission_b", "severity", "description"], [
            ["R1", "DOC-CREATE", "PAYMENT-RELEASE", "high", "Create and release"],
        ])

    def tearDown(self):
        self.temp.cleanup()

    @staticmethod
    def _write(path, headers, rows):
        with path.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow(headers)
            writer.writerows(rows)

    def _load(self):
        return load_inputs(self.assignments, self.role_permissions, self.rules)

    def test_detects_conflict_across_two_assigned_roles(self):
        assignments, mappings, rules = self._load()
        report = analyze(assignments, mappings, rules)
        self.assertEqual(report["summary"]["findings"], 1)
        finding = report["findings"][0]
        self.assertEqual(finding["user_id"], "U1")
        self.assertEqual(finding["roles_for_a"], ["REQUEST"])
        self.assertEqual(finding["roles_for_b"], ["APPROVE"])

    def test_user_without_both_permissions_has_no_finding(self):
        assignments, mappings, rules = self._load()
        report = analyze(assignments, mappings, rules)
        self.assertEqual([row["user_id"] for row in report["findings"]], ["U1"])

    def test_duplicate_assignments_and_mappings_do_not_duplicate_finding(self):
        self._write(self.assignments, ["user_id", "role_id"], [
            ["U1", "REQUEST"], ["U1", "REQUEST"], ["U1", "APPROVE"],
        ])
        self._write(self.role_permissions, ["role_id", "permission_id"], [
            ["REQUEST", "DOC-CREATE"], ["REQUEST", "DOC-CREATE"],
            ["APPROVE", "PAYMENT-RELEASE"],
        ])
        assignments, mappings, rules = self._load()
        self.assertEqual(analyze(assignments, mappings, rules)["summary"]["findings"], 1)

    def test_assigned_role_without_permission_mapping_fails_closed(self):
        self._write(self.assignments, ["user_id", "role_id"], [["U1", "UNKNOWN"]])
        with self.assertRaisesRegex(InputError, "sem mapeamento"):
            self._load()

    def test_rule_with_unmapped_permission_fails_closed(self):
        self._write(self.rules, ["rule_id", "permission_a", "permission_b", "severity", "description"], [
            ["R1", "DOC-CREATE", "NOT-MAPPED", "high", "Invalid example"],
        ])
        with self.assertRaisesRegex(InputError, "sem mapeamento"):
            self._load()

    def test_markdown_is_readable_and_includes_limitations(self):
        assignments, mappings, rules = self._load()
        markdown = render_markdown(analyze(assignments, mappings, rules))
        self.assertIn("# Relatório demonstrativo de conflitos SoD", markdown)
        self.assertIn("U1", markdown)
        self.assertIn("Revisão humana necessária", markdown)
        self.assertIn("não é produto oficial SAP", markdown)


if __name__ == "__main__":
    unittest.main()
