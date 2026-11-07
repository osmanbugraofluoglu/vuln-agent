import argparse
import json
import sys
import time
from pathlib import Path

from agent.llm import analyze_function
from agent.output_validator import validate_model_output

# Model hata verirse / cevap doğrulayıcıdan geçmezse kaç kez denenir (ilk deneme dahil)
ATTEMPTS = 2


def decision_status(decision):
    if decision is True:
        return "acik_adayi"
    if decision is False:
        return "dusuk_oncelik"
    return "belirsiz"


def static_fallback(function_data, status, reason, errors=None):
    """Model sonucu yoksa fonksiyonun statik bulgularını aynen sonuca yazar.
    Hiçbir durumda statik bulgu sonuçtan düşmemeli."""
    bulgular = []
    for i, f in enumerate(function_data.get("findings", []), 1):
        bulgular.append({
            "no": i,
            "satir": f.get("line"),
            "gercek_acik": None,
            "acik_turu": None,
            "kod_kaniti": None,
            "aciklama": reason,
            "guven": None,
            "rapor_durumu": status,
            # statik bulgunun kendisi (model kararı olmadığı için rapor bunu kullanır)
            "type": f.get("type"),
            "cwe": f.get("cwe"),
            "message": f.get("message"),
        })
    out = {
        "file": function_data.get("file"),
        "function": function_data.get("function"),
        "start_line": function_data.get("start_line"),
        "status": status,
        "reason": reason,
        "findings": function_data.get("findings", []),
        "bulgular": bulgular,
    }
    if errors:
        out["errors"] = errors
    return out


def analyze_with_retry(function_data, analyze=None, attempts=ATTEMPTS):
    """(cevap, hatalar). Cevap None ise bütün denemeler başarısız oldu."""
    analyze = analyze or analyze_function
    errors = []
    for _ in range(attempts):
        try:
            response = analyze(function_data)
            return validate_model_output(response, function_data), errors
        except Exception as error:  # ağ, zaman aşımı, bozuk JSON, doğrulama ...
            errors.append(f"{type(error).__name__}: {error}")
    return None, errors


def process_functions(functions, limit=0, analyze=None, log=print):
    """functions.json gruplarını modele gönderir. Dönen liste HER grup için bir kayıt içerir:
    model sonucu, model hatası (statik bulgular aynen) veya analiz edilemedi (bağlam yok)."""
    processable, results = [], []
    for function_data in functions:
        name = function_data.get("function")
        code = function_data.get("code_context")
        if name and isinstance(code, str) and code.strip():
            processable.append(function_data)
        else:
            results.append(static_fallback(
                function_data, "not_analyzed",
                "Fonksiyon adı veya kaynak bağlamı yok; model doğrulaması yapılmadı."))

    todo = processable[:limit] if limit > 0 else processable
    # --limit ile atlananlar da sonuçta kalsın (statik bulgu kaybolmasın)
    for function_data in processable[len(todo):]:
        results.append(static_fallback(
            function_data, "not_analyzed", "--limit nedeniyle modele gönderilmedi."))

    log(f"Analiz edilecek fonksiyon: {len(todo)}")
    log(f"Baglami eksik / atlanan grup: {len(results)}")

    started = time.perf_counter()
    for index, function_data in enumerate(todo, 1):
        name = function_data.get("function")
        elapsed = time.perf_counter() - started
        eta = ""
        if index > 1:
            remaining = elapsed / (index - 1) * (len(todo) - index + 1)
            eta = f" (gecen {elapsed / 60:.1f} dk, tahmini kalan ~{remaining / 60:.1f} dk)"
        log(f"[{index}/{len(todo)}] {name}{eta}")

        start = time.perf_counter()
        response, errors = analyze_with_retry(function_data, analyze)
        duration = round(time.perf_counter() - start, 2)

        if response is None:
            log(f"    Model hatasi ({len(errors)} deneme): {errors[-1]}"
                " -> statik bulgular aynen yaziliyor")
            entry = static_fallback(
                function_data, "model_hatasi",
                f"Model doğrulaması {len(errors)} denemede de başarısız oldu; "
                "statik analiz bulgusu olduğu gibi raporlanıyor.", errors)
            entry["duration_seconds"] = duration
            results.append(entry)
            continue

        for finding in response["bulgular"]:
            finding["rapor_durumu"] = decision_status(finding["gercek_acik"])
        entry = {
            "file": function_data.get("file"),
            "function": name,
            "start_line": function_data.get("start_line"),
            "duration_seconds": duration,
            "bulgular": response["bulgular"],
        }
        if errors:  # ilk deneme başarısız, yeniden deneme başarılı
            entry["retried_errors"] = errors
        results.append(entry)
    return results


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--input",
        default="docs/ornek/functions_ornek.json"
    )

    parser.add_argument(
        "--output",
        default="model_results.json"
    )

    parser.add_argument(
        "--limit",
        type=int,
        default=1,
        help="0 = tum fonksiyonlar"
    )

    args = parser.parse_args()

    with open(args.input, encoding="utf-8") as file:
        functions = json.load(file)

    if not isinstance(functions, list):
        raise ValueError("functions.json must be a list")

    results = process_functions(
        functions, args.limit,
        log=lambda msg: print(msg, flush=True)
    )

    output_path = Path(args.output)
    output_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    output_path.write_text(
        json.dumps(
            results,
            indent=2,
            ensure_ascii=False
        ),
        encoding="utf-8"
    )

    failed = sum(1 for r in results if r.get("status") == "model_hatasi")
    print(f"\nResults saved: {output_path}")
    if failed:
        print(f"Model hatasi: {failed} fonksiyon (statik bulgulari aynen raporda)",
              file=sys.stderr)


if __name__ == "__main__":
    main()
