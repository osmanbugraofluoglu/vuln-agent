import json
from agent.llm import analyze_function


def main():
    function_data = {
        "language": "c",
        "function": "save_name",
        "code_context": """
void save_name(const char *name) {
    char buf[16];
    snprintf(buf, sizeof(buf), "%s", name);
}
""",
        "callers": [],
        "findings": [
            {
                "line": 3,
                "type": "unsafeStringCopy",
                "cwe": "CWE-120",
                "message": "Possible buffer overflow",
                "input_reaches": True,
                "input_flow": []
            }
        ]
    }

    result = analyze_function(function_data)

    print(json.dumps(
        result,
        indent=4,
        ensure_ascii=False
    ))


if __name__ == "__main__":
    main()