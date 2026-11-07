import re


def get_source_line(code_context, line_number):
    lines = code_context.splitlines()

    # Osman'ın satır numaralı formatı: 16 | strcpy(...)
    for line in lines:
        match = re.match(r"^\s*(\d+)\s*\|\s?(.*)$", line)

        if match and int(match.group(1)) == line_number:
            return match.group(2).strip()

    # Basit test kodlarının numarasız formatı
    if any(re.match(r"^\s*\d+\s*\|", x) for x in lines):
        return None

    nonempty = [x.strip() for x in lines if x.strip()]

    if 1 <= line_number <= len(nonempty):
        return nonempty[line_number - 1]

    return None


def verify_buffer_copy(function_data, finding):
    code = function_data.get("code_context", "")
    line_number = finding.get("line")

    result = {
        "status": "unknown",
        "line": line_number,
        "evidence": None,
        "reason": "The operation could not be verified."
    }

    if not isinstance(line_number, int):
        return result

    source_line = get_source_line(code, line_number)

    if not source_line:
        return result

    result["evidence"] = source_line

    # Sadece belirli snprintf kullanımını tanıyoruz.
    safe_pattern = (
        r'snprintf\s*\(\s*([a-zA-Z_]\w*)\s*,'
        r'\s*sizeof\s*\(\s*\1\s*\)\s*,'
        r'\s*"%s"\s*,\s*[a-zA-Z_]\w*\s*\)\s*;'
    )

    match = re.fullmatch(safe_pattern, source_line)

    if match:
        buffer_name = match.group(1)

        declaration_pattern = (
            rf"\bchar\s+{re.escape(buffer_name)}"
            rf"\s*\[\s*(\d+)\s*\]\s*;"
        )

        declaration = re.search(declaration_pattern, code)

        if declaration and int(declaration.group(1)) > 0:
            result["status"] = "safe_for_buffer_overflow"
            result["reason"] = (
                "snprintf uses sizeof of the destination "
                "character array, limiting the number of bytes written."
            )

            return result

    # Kontrolsüz strcpy kullanımını risk adayı olarak işaretle.
    unsafe_pattern = (
        r"strcpy\s*\(\s*([a-zA-Z_]\w*)\s*,"
        r"\s*[a-zA-Z_]\w*\s*\)\s*;"
    )

    match = re.fullmatch(unsafe_pattern, source_line)

    if match:
        result["status"] = "potentially_unsafe"
        result["reason"] = (
            "strcpy does not enforce destination bounds. "
            "Source length and data flow require verification."
        )

    return result