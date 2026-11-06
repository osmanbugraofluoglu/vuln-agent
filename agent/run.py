import argparse
import json
import time
from pathlib import Path

from agent.llm import analyze_function
from agent.output_validator import validate_model_output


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

    # Modelin inceleyebilecegi fonksiyonlari ayir.
    processable = []
    unprocessed = []

    for function_data in functions:
        name = function_data.get("function")
        code = function_data.get("code_context")

        if name and isinstance(code, str) and code.strip():
            processable.append(function_data)
        else:
            unprocessed.append({
                "file": function_data.get("file"),
                "function": name,
                "status": "not_analyzed",
                "reason": "Missing function name or source context",
                "findings": function_data.get("findings", [])
            })

    # Limit yalnizca analiz edilebilir fonksiyonlara uygulanir.
    functions = processable

    if args.limit > 0:
        functions = functions[:args.limit]

    # Analiz edilemeyen bulgulari kaybetme.
    results = unprocessed.copy()

    print(f"Analiz edilecek fonksiyon: {len(functions)}")
    print(f"Baglami eksik grup: {len(unprocessed)}")

    for index, function_data in enumerate(functions, 1):
        name = function_data.get("function")

        print(f"[{index}/{len(functions)}] {name}")

        start = time.perf_counter()

        try:
            response = analyze_function(function_data)
            response = validate_model_output(
                response,
                function_data
            )

            for finding in response["bulgular"]:
                decision = finding["gercek_acik"]

                if decision is True:
                    finding["rapor_durumu"] = "acik_adayi"

                elif decision is False:
                    finding["rapor_durumu"] = "dusuk_oncelik"

                else:
                    finding["rapor_durumu"] = "belirsiz"

            results.append({
                "file": function_data.get("file"),
                "function": name,
                "duration_seconds": round(
                    time.perf_counter() - start, 2
                ),
                "bulgular": response["bulgular"]
            })

        except Exception as error:
            print(f"Analysis error: {error}")

            results.append({
                "file": function_data.get("file"),
                "function": name,
                "error": str(error)
            })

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

    print(f"\nResults saved: {output_path}")


if __name__ == "__main__":
    main()