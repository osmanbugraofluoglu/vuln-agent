import re


def validate_model_output(response, function_data):

    findings = function_data.get("findings", [])
    results = response.get("bulgular")

    if not isinstance(results, list):
        raise ValueError("bulgular must be a list")

    if len(results) != len(findings):
        raise ValueError(
            "Model returned an incorrect number of findings"
        )

    seen = set()

    for result in results:

        no = result.get("no")

        if type(no) is not int or not 1 <= no <= len(findings):
            raise ValueError("Invalid finding number")

        if no in seen:
            raise ValueError("Duplicate finding number")

        seen.add(no)

        expected_line = findings[no - 1]["line"]

        if result.get("satir") != expected_line:
            raise ValueError(
                f"Finding {no}: incorrect line number"
            )

        decision = result.get("gercek_acik")

        if decision is not None and type(decision) is not bool:
            raise ValueError(
                f"Finding {no}: invalid vulnerability decision"
            )

        cwe = result.get("acik_turu")

        if decision is True:
            if not (
                isinstance(cwe, str)
                and re.fullmatch(r"CWE-\d+", cwe)
            ):
                raise ValueError(
                    f"Finding {no}: invalid CWE format: {cwe}"
                )

        elif cwe is not None:
            raise ValueError(
                f"Finding {no}: false positive must have null CWE"
            )

        if result.get("guven") not in (
            "yuksek", "orta", "dusuk"
        ):
            raise ValueError(
                f"Finding {no}: invalid confidence"
            )

        if not isinstance(result.get("aciklama"), str):
            raise ValueError(
                f"Finding {no}: missing explanation"
            )

    return response