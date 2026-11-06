#

import json
import time
from pathlib import Path

from agent.llm import analyze_function


def main():

    file_path = Path(
        "docs/ornek/functions_ornek.json"
    )

    with open(file_path, encoding="utf-8") as file:
        functions = json.load(file)

    function_data = functions[0]

    print("Analyzing:", function_data["function"])

    start = time.perf_counter()

    result = analyze_function(function_data)

    duration = time.perf_counter() - start

    print("\nSECURITY ANALYSIS:")
    print(json.dumps(
        result,
        indent=4,
        ensure_ascii=False
    ))

    print(f"\nDuration: {duration:.2f} seconds")


if __name__ == "__main__":
    main()