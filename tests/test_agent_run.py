"""
agent/run.py testleri (gerçek model çağrılmaz; sahte "model" fonksiyonları kullanılır).
Asıl kontrol: model hata verse ya da cevabı doğrulayıcıdan geçmese bile hiçbir statik bulgu
sonuçtan düşmemeli. Önceden run.py hata durumunda fonksiyonun bulgularını hiç yazmıyordu
(7 Kasım gerçek model testinde store_name ve copy_overflow bu yüzden kayboluyordu).
"""

import sys
import unittest
import urllib.error
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agent import run  # noqa: E402

GROUPS = [
    {"file": "examples/vulnerable.c", "language": "c", "function": "copy_overflow",
     "start_line": 53, "end_line": 58, "code_context": "  57 |     strcpy(buf, \"...\");",
     "findings": [
         {"line": 57, "type": "bufferAccessOutOfBounds", "tool": "cppcheck",
          "message": "Buffer is accessed out of bounds", "cwe": "CWE-788"},
         {"line": 57, "type": "unsafeStringCopy", "tool": "pattern",
          "message": "strcpy()", "cwe": "CWE-120"}]},
    {"file": "examples/x.c", "language": "c", "function": "ok_func", "start_line": 1,
     "end_line": 3, "code_context": "   2 |     gets(b);",
     "findings": [{"line": 2, "type": "dangerousGets", "tool": "pattern",
                   "message": "gets()", "cwe": "CWE-242"}]},
    {"file": "examples/y.c", "language": "c", "function": None, "start_line": None,
     "end_line": None, "code_context": None,
     "findings": [{"line": 1, "type": "x", "tool": "cppcheck", "message": "global",
                   "cwe": None}]},
]


def good_answer(group, decision=True):
    return {"bulgular": [{"no": i, "satir": f["line"], "kod_kaniti": "x", "aciklama": "x",
                          "gercek_acik": decision, "acik_turu": f["cwe"] if decision else None,
                          "guven": "orta"} for i, f in enumerate(group["findings"], 1)]}


def wrong_count(group):  # aynı satırdaki iki bulguya tek cevap (gerçekte görülen hata)
    return {"bulgular": good_answer(group)["bulgular"][:1]}


def bad_cwe(group):  # 'CWE' yerine açık adı (doğrulayıcı reddeder)
    a = good_answer(group)
    for b in a["bulgular"]:
        b["acik_turu"] = "Buffer Overflow"
    return a


def not_json(group):
    raise ValueError("Expecting value: line 1 column 1 (char 0)")


def ollama_down(group):
    raise urllib.error.URLError("[WinError 10061] bağlantı reddedildi")


def static_keys(groups):
    return sorted((g["file"], g["function"] or "", f["line"], f["type"])
                  for g in groups for f in g["findings"])


def result_keys(results):
    """Sonuçtaki her bulgu (model cevabı veya statik yedek) -> statik bulguya eşlenir."""
    by_func = {(g["file"], g["function"]): g for g in GROUPS}
    keys = []
    for r in results:
        g = by_func[(r["file"], r["function"])]
        for b in r["bulgular"]:
            f = g["findings"][b["no"] - 1]
            keys.append((g["file"], g["function"] or "", f["line"], f["type"]))
    return sorted(keys)


class Counter:
    def __init__(self, fn):
        self.fn, self.calls = fn, 0

    def __call__(self, group):
        self.calls += 1
        return self.fn(group)


def quiet(_msg):
    pass


class RunFallbackTest(unittest.TestCase):
    def check_no_loss(self, results):
        self.assertEqual(result_keys(results), static_keys(GROUPS))
        self.assertEqual(len(results), len(GROUPS))

    def test_every_failure_kind_keeps_static_findings(self):
        # wrong_count sadece 2 bulgulu copy_overflow'u bozar (tek bulguluda cevap sayısı doğru)
        for broken, n_failed in ((wrong_count, 1), (bad_cwe, 2), (not_json, 2), (ollama_down, 2)):
            with self.subTest(broken.__name__):
                model = Counter(broken)
                results = run.process_functions(GROUPS, analyze=model, log=quiet)
                self.check_no_loss(results)
                failed = [r for r in results if r.get("status") == "model_hatasi"]
                self.assertEqual(len(failed), n_failed)
                # başarısız olan her fonksiyon 1 kez yeniden denendi, başarılı olan 1 kez çağrıldı
                self.assertEqual(model.calls, n_failed * run.ATTEMPTS + (2 - n_failed))
                for r in failed:
                    self.assertEqual(len(r["errors"]), run.ATTEMPTS)
                    for b in r["bulgular"]:
                        self.assertEqual(b["rapor_durumu"], "model_hatasi")
                        self.assertIsNone(b["gercek_acik"])
                        self.assertTrue(b["type"] and b["message"])  # statik bilgi aynen
                    self.assertEqual(r["findings"], next(
                        g for g in GROUPS if g["function"] == r["function"])["findings"])

    def test_retry_succeeds_second_time(self):
        state = {"n": 0}

        def flaky(group):
            state["n"] += 1
            return wrong_count(group) if state["n"] == 1 else good_answer(group)

        results = run.process_functions(GROUPS, analyze=flaky, log=quiet)
        self.check_no_loss(results)
        first = next(r for r in results if r["function"] == "copy_overflow")
        self.assertNotIn("status", first)
        self.assertEqual(len(first["retried_errors"]), 1)
        self.assertEqual([b["rapor_durumu"] for b in first["bulgular"]],
                         ["acik_adayi", "acik_adayi"])

    def test_model_says_not_vuln_finding_stays(self):
        results = run.process_functions(GROUPS, analyze=lambda g: good_answer(g, False), log=quiet)
        self.check_no_loss(results)
        r = next(r for r in results if r["function"] == "ok_func")
        self.assertEqual(r["bulgular"][0]["rapor_durumu"], "dusuk_oncelik")

    def test_no_context_and_limit_are_kept(self):
        results = run.process_functions(GROUPS, limit=1, analyze=good_answer, log=quiet)
        self.check_no_loss(results)  # --limit ile atlanan da sonuçta
        statuses = sorted(r.get("status", "analiz") for r in results)
        self.assertEqual(statuses, ["analiz", "not_analyzed", "not_analyzed"])
        self.assertTrue(all("start_line" in r for r in results))


if __name__ == "__main__":
    unittest.main()
