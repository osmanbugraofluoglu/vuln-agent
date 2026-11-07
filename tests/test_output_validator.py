"""
agent/output_validator.py testleri (model çağrılmaz).
Gerekçe-karar tutarlılık kuralı: karar false ama gerekçe bir kontrol eksikliği söylüyorsa
karar belirsiz (null) yapılır. Örnek metinler 7 Kasım gerçek model testinden
(docs/model_test/ex_model_results.json) alındı.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agent.output_validator import admits_missing_check, validate_model_output  # noqa: E402

# Gerekçe "kontrol yok" diyor, karar false verilmişti (açık kaybı)
CONTRADICTORY = [
    "The code does not perform any bounds checking on the 'index' parameter before using it "
    "to access the 'prices' array.",
    "The code does not include any index bounds checking before accessing the array 'table'.",
    "The code checks if 'i' is less than 0 and returns 0 if true. However, it does not check "
    "if 'i' is within the bounds of the 'table' array.",
    "There is no bounds check on the index.",
    "The input is not validated before use.",
    "İndeks için sınır kontrolü yok.",
]
# Güvenli olduğunu anlatan gerekçeler: kural tetiklenmemeli
CONSISTENT_SAFE = [
    "The format string 'fmt' is a constant and does not originate from an external source.",
    "The code checks if 'i' is equal to -1 before accessing 'table[i]'. This ensures that 'i' "
    "is within the valid range for the array 'table'.",
    "The bitwise AND with 3 limits 'i' to a maximum value of 3, so it does not exceed the bounds.",
    "The source is a constant string literal that is shorter than the destination buffer.",
    "The query uses a PreparedStatement with a placeholder; the value is not concatenated.",
]


def _function(n=1):
    return {"findings": [{"line": 10 + i, "type": "x", "cwe": "CWE-129"} for i in range(n)]}


def _answer(decision, aciklama, cwe=None, own="CWE-129"):
    return {"bulgular": [{"no": 1, "satir": 10, "gercek_acik": decision, "acik_turu": cwe,
                          "kod_kaniti": "x", "aciklama": aciklama, "guven": "orta",
                          "bagimsiz_cwe": own}]}


class ConsistencyRuleTest(unittest.TestCase):
    def test_detects_missing_check(self):
        for text in CONTRADICTORY:
            self.assertTrue(admits_missing_check(text), text)

    def test_ignores_safe_explanations(self):
        for text in CONSISTENT_SAFE:
            self.assertFalse(admits_missing_check(text), text)

    def test_false_with_missing_check_becomes_null(self):
        out = validate_model_output(_answer(False, CONTRADICTORY[0]), _function())
        b = out["bulgular"][0]
        self.assertIsNone(b["gercek_acik"])
        self.assertIsNone(b["acik_turu"])
        self.assertIn("dogrulayici_notu", b)

    def test_false_with_safe_reason_unchanged(self):
        out = validate_model_output(_answer(False, CONSISTENT_SAFE[0]), _function())
        self.assertIs(out["bulgular"][0]["gercek_acik"], False)
        self.assertNotIn("dogrulayici_notu", out["bulgular"][0])

    def test_true_never_changed(self):
        out = validate_model_output(_answer(True, CONTRADICTORY[0], cwe="CWE-129"), _function())
        self.assertIs(out["bulgular"][0]["gercek_acik"], True)
        self.assertEqual(out["bulgular"][0]["acik_turu"], "CWE-129")

    def test_invalid_own_cwe_ignored(self):
        out = validate_model_output(_answer(True, "x", cwe="CWE-129", own="Buffer Overflow"),
                                    _function())
        self.assertIsNone(out["bulgular"][0]["bagimsiz_cwe"])

    def test_cwe_with_name_normalized(self):
        # 7 Kasım koşusunda store_name bu yüzden reddedilip bütün bulguları kaybolmuştu
        out = validate_model_output(
            _answer(True, "x", cwe="CWE-120: Buffer Copy without Checking Size of Input",
                    own="CWE-120 (Classic Buffer Overflow)"), _function())
        self.assertEqual(out["bulgular"][0]["acik_turu"], "CWE-120")
        self.assertEqual(out["bulgular"][0]["bagimsiz_cwe"], "CWE-120")

    def test_name_only_cwe_still_raises(self):
        with self.assertRaises(ValueError):
            validate_model_output(_answer(True, "x", cwe="Buffer Overflow"), _function())

    def test_existing_checks_still_raise(self):
        with self.assertRaises(ValueError):  # yanlış satır
            bad = _answer(True, "x", cwe="CWE-129")
            bad["bulgular"][0]["satir"] = 99
            validate_model_output(bad, _function())


if __name__ == "__main__":
    unittest.main()
