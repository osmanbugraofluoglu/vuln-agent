#

import json
import re
from functools import lru_cache
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parents[1]

DATA_FILE = BASE_DIR / "data" / "cwe" / "cwe_records.json"


@lru_cache(maxsize=1)
def load_cwe_database():
    with open(DATA_FILE, "r", encoding="utf-8") as file:
        records = json.load(file)

    return {
        record["id"].upper(): record
        for record in records
    }


def get_cwe_references(findings, max_items=3):
    database = load_cwe_database()

    references = []
    seen = set()

    for finding in findings:
        raw_cwe = finding.get("cwe")

        if not isinstance(raw_cwe, str):
            continue

        match = re.fullmatch(
            r"CWE[-\s]*(\d+)",
            raw_cwe.strip(),
            re.IGNORECASE
        )

        if not match:
            continue

        cwe_id = f"CWE-{int(match.group(1))}"

        if cwe_id in seen:
            continue

        seen.add(cwe_id)

        record = database.get(cwe_id)

        if record is None:
            continue

        description = " ".join(
            record.get("description", "").split()
        )

        mitigations = record.get("mitigations", [])

        mitigation = (
            mitigations[0][:200]
            if mitigations else ""
        )

        references.append({
            "id": cwe_id,
            "name": record["name"],
            "description": description[:400],
            "mitigation": mitigation,
            "source": record["source"]
        })

        if len(references) >= max_items:
            break

    return references