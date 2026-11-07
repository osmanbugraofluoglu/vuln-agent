import re

# Gerekçede bir kontrolün / doğrulamanın / sınırın EKSİK olduğunu söyleyen ifadeler.
# Gerçek model testinde (docs/DURUM.md) 5 açık kaybının 4'ünde model gerekçede
# "sınır kontrolü yok" yazıp kararı false vermişti. Desenler sadece bir "kontrol"
# kelimesinin doğrudan olumsuzlanmasını yakalar ("does not exceed the bounds" gibi
# güvenli anlatımları değil).
_CHECK_WORD = (r"(?:check\w*|validat\w*|verif\w*|sanitiz\w*|bounds?[- ]check\w*|"
               r"length check\w*|size check\w*|range check\w*)")
MISSING_CHECK_PATTERNS = [re.compile(p, re.IGNORECASE) for p in (
    # does not check / does not perform any bounds checking / without validating
    rf"\b(?:does not|doesn't|do not|don't|did not|didn't|never|fails? to|without)\s+"
    rf"(?:\w+\s+){{0,4}}?{_CHECK_WORD}",
    # no bounds check / no validation / no length checking
    rf"\bno\s+(?:\w+\s+){{0,2}}?{_CHECK_WORD}",
    rf"\bno\s+(?:\w+\s+){{0,1}}?(?:validation|sanitization|verification)\b",
    # lacks validation / missing bounds check / absence of checks
    rf"\b(?:lacks?|lacking|missing|absence of)\s+(?:\w+\s+){{0,3}}?"
    rf"(?:{_CHECK_WORD}|validation|sanitization|bounds?)",
    # is not checked / are not validated
    r"\b(?:is|are|was|were)\s+not\s+(?:\w+\s+){0,2}?"
    r"(?:checked|validated|verified|sanitized|bounded)\b",
    # only checks the lower bound / only checks one side
    r"\bonly\s+checks?\s+(?:the\s+)?(?:lower|upper|one)\b",
    # Türkçe
    r"\bkontrol(?:ü|u|leri)?\s+(?:yok|yapılmıyor|yapılmamış|edilmiyor|edilmemiş|eksik)",
    r"\bkontrol\s+edilmeden\b",
    r"\b(?:doğrulanmıyor|doğrulanmadan|kontrolsüz)\b",
)]


def admits_missing_check(text):
    """Gerekçe bir koruma eksikliğini ifade ediyor mu?"""
    return isinstance(text, str) and any(p.search(text) for p in MISSING_CHECK_PATTERNS)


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

        # "CWE-120: Buffer Copy without ..." -> "CWE-120". Model bazen CWE'nin adını da
        # yazıyor; reddedilirse run.py fonksiyonun bütün bulgularını kaybeder.
        if isinstance(cwe, str):
            m = re.match(r"\s*(CWE-\d+)\b", cwe)
            if m and m.group(1) != cwe:
                cwe = result["acik_turu"] = m.group(1)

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

        # Modelin kendi CWE tahmini (isteğe bağlı alan): biçimi bozuksa yok say
        own = result.get("bagimsiz_cwe")
        if isinstance(own, str) and re.match(r"\s*CWE-\d+\b", own):
            own = result["bagimsiz_cwe"] = re.match(r"\s*(CWE-\d+)", own).group(1)
        if own is not None and not (
            isinstance(own, str) and re.fullmatch(r"CWE-\d+", own)
        ):
            result["bagimsiz_cwe"] = None

        # Gerekçe-karar tutarlılığı: gerekçe koruma eksikliği söylüyor ama karar
        # false ise kararı belirsiz (null) yap. Sadece false -> null; asla true üretmez.
        if decision is False and admits_missing_check(result.get("aciklama")):
            result["gercek_acik"] = None
            result["acik_turu"] = None
            result["dogrulayici_notu"] = (
                "Karar false idi; gerekçe bir kontrol / doğrulama eksikliği ifade "
                "ettiği için belirsiz (null) yapıldı."
            )

    return response