import json
import time

from agent.llm import analyze_function
from agent.output_validator import validate_model_output


def make_case(name, code, line, cwe, issue_type, expected):
    return {
        "name": name,
        "expected": expected,
        "data": {
            "language": "c",
            "function": name,
            "code_context": code,
            "callers": [],
            "findings": [
                {
                    "line": line,
                    "type": issue_type,
                    "cwe": cwe,
                    "message": "Possible security vulnerability",
                    "input_reaches": True,
                    "input_flow": []
                }
            ]
        }
    }


CASES = [
    make_case(
        "unsafe_copy",
        """void save_name(const char *name) {
    char buf[16];
    strcpy(buf, name);
}""",
        3, "CWE-120", "unsafeStringCopy", True
    ),

    make_case(
        "safe_copy",
        """void save_name(const char *name) {
    char buf[16];
    snprintf(buf, sizeof(buf), "%s", name);
}""",
        3, "CWE-120", "unsafeStringCopy", False
    ),

    make_case(
        "unsafe_format",
        """void log_message(void) {
    char input[64];
    if (fgets(input, sizeof(input), stdin)) {
        printf(input);
    }
}""",
        4, "CWE-134", "formatString", True
    ),

    make_case(
        "safe_format",
        """void log_message(void) {
    char input[64];
    if (fgets(input, sizeof(input), stdin)) {
        printf("%s", input);
    }
}""",
        4, "CWE-134", "formatString", False
    ),
]


def main():
    tp = fp = tn = fn = unknown = errors = 0

    for case in CASES:
        print(f"\nTesting: {case['name']}", flush=True)

        start = time.perf_counter()

        try:
            response = analyze_function(case["data"])

            validate_model_output(response, case["data"])

            decision = response["bulgular"][0]["gercek_acik"]
            expected = case["expected"]

            if decision is None:
                unknown += 1
                result = "UNKNOWN"
            elif decision and expected:
                tp += 1
                result = "TP"
            elif decision and not expected:
                fp += 1
                result = "FP"
            elif not decision and not expected:
                tn += 1
                result = "TN"
            else:
                fn += 1
                result = "FN"

            print("Expected:", expected)
            print("Predicted:", decision)
            print("Result:", result)
            print(
                "Explanation:",
                response["bulgular"][0].get("aciklama")
            )

        except Exception as exc:
            errors += 1
            print("ERROR:", exc)

        duration = time.perf_counter() - start
        print(f"Duration: {duration:.2f}s")

    precision = tp / (tp + fp) if tp + fp else 0
    recall = tp / (tp + fn) if tp + fn else 0
    f1 = (
        2 * precision * recall / (precision + recall)
        if precision + recall else 0
    )

    print("\n===== EVALUATION =====")
    print(f"TP={tp}, FP={fp}, TN={tn}, FN={fn}")
    print(f"Unknown={unknown}, Errors={errors}")
    print(f"Precision={precision:.3f}")
    print(f"Recall={recall:.3f}")
    print(f"F1={f1:.3f}")
    print(
        f"Coverage={(tp + fp + tn + fn) / len(CASES):.3f}"
    )

    if unknown or errors:
        print(
            "WARNING: Metrics exclude unknown/error cases. "
            "Check coverage before interpreting results."
        )


if __name__ == "__main__":
    main()