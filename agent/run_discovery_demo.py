import json
import time

from agent.discovery import discover_vulnerabilities


samples = {
    "Test A": """
void save_name(const char *name) {
    char buf[16];
    snprintf(buf, sizeof(buf), "%s", name);
}
""",
    "Test B": """
void save_name(const char *name) {
    char buf[16];
    strcpy(buf, name);
}
"""
}


for test_name, source_code in samples.items():

    print(f"\n--- {test_name} ---")

    start = time.perf_counter()

    result = discover_vulnerabilities(source_code)

    duration = time.perf_counter() - start

    print(json.dumps(
        result,
        indent=4,
        ensure_ascii=False
    ))

    print(f"Duration: {duration:.2f} seconds")