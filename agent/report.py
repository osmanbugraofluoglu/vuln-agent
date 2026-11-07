"""
Birleşik rapor: statik analiz (findings.json + functions.json) + model doğrulaması
(agent/run.py çıktısı, isteğe bağlı) -> rapor.json (makine için) + rapor.html (hoca için).

Kullanım (proje kökünden; run.ps1 bunu çağırır):
    python -m agent.report --target examples --findings findings.json --functions functions.json
        [--model-results model_results.json] --model-state calisti|atlandi|hata
        [--model-note "..."] [--model-name qwen2.5-coder:7b]
        [--static-seconds 3.1] [--model-seconds 180] --out-json rapor.json --out-html rapor.html

İlkeler:
  - findings.json'daki HER bulgu rapora girer (güvenlikle ilgisiz olanlar en altta "bilgi").
    Model "açık değil" dese, hata verse ya da hiç çalışmasa bile bulgu raporda kalır;
    sadece önceliği değişir.
  - rapor.html tek dosya, internetsiz açılır: dış CSS / JS / font yok. Kaynak koddan ve
    modelden gelen her metin HTML olarak kaçışlanır (güvenilmeyen veri).

Öncelik:
  model "açık"                                   -> yüksek
  model "açık değil"                             -> düşük
  model kararı yok (belirsiz / hata / çalışmadı) -> input_reaches true: yüksek, null: orta,
                                                    false: düşük
  güvenlikle ilgisiz (cppcheck stil vb.)         -> bilgi
"""

import argparse
import datetime
import html
import json
import re
from collections import Counter
from pathlib import Path

from agent.rag import load_cwe_database

C_EXTENSIONS = {".c", ".h", ".cpp", ".cc", ".cxx", ".hpp", ".hh"}  # analysis/context.py ile aynı
JAVA_EXTENSIONS = {".java"}
LANG_NAMES = {"c": "C", "java": "Java", "csharp": "C#"}
PRIORITIES = ["yuksek", "orta", "dusuk", "bilgi"]
PRIORITY_LABELS = {"yuksek": "Yüksek", "orta": "Orta", "dusuk": "Düşük", "bilgi": "Bilgi"}
MODEL_LABELS = {
    "acik_adayi": "Açık (model doğruladı)",
    "dusuk_oncelik": "Açık değil (model)",
    "belirsiz": "Belirsiz (model emin değil)",
    "model_hatasi": "Model hatası (statik bulgu aynen)",
    "not_analyzed": "Modele gönderilmedi",
    "model_calismadi": "Model çalıştırılmadı",
    "guvenlik_disi": "Modele gönderilmez (güvenlikle ilgisiz)",
}


MODEL_REASONS = {  # run.ps1 ASCII olduğu için Türkçe metni burada üretir
    "no_model_flag": "-NoModel seçeneğiyle çalıştırıldı; model adımı atlandı.",
    "ollama_down": "Ollama'ya ulaşılamadı ({detail}); model adımı atlandı.",
    "model_missing": "Ollama çalışıyor ama '{detail}' modeli yüklü değil; model adımı atlandı.",
    "model_failed": "Model adımı hata verdi ({detail}); sadece statik sonuçlar raporlandı.",
}


def load_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8")) if path else None


def count_files(target):
    t = Path(target)
    files = [t] if t.is_file() else [p for p in t.rglob("*") if p.is_file()]
    c = Counter()
    for p in files:
        if p.suffix in C_EXTENSIONS:
            c["c"] += 1
        elif p.suffix in JAVA_EXTENSIONS:
            c["java"] += 1
    return c


def cwe_name(cwe, db):
    if not cwe:
        return None
    m = re.fullmatch(r"CWE-(\d+)", str(cwe).strip())
    rec = db.get(f"CWE-{int(m.group(1))}") if m else None
    return rec["name"] if rec else None


def priority(model_status, decision, reaches, security_relevant):
    if not security_relevant:
        return "bilgi"
    if decision is True:
        return "yuksek"
    if decision is False:
        return "dusuk"
    if reaches is True:
        return "yuksek"
    if reaches is False:
        return "dusuk"
    return "orta"


def build(args):
    findings = load_json(args.findings) or []
    groups = load_json(args.functions) or []
    results = load_json(args.model_results) if args.model_results and \
        Path(args.model_results).exists() else None
    try:
        db = load_cwe_database()
    except OSError:
        db = {}

    # functions.json: (dosya, satır, tür, araç) -> (grup, bulgu sırası, bulgu)
    by_key = {}
    for g in groups:
        for i, f in enumerate(g["findings"], 1):
            by_key.setdefault((g["file"], f["line"], f["type"], f["tool"]), (g, i, f))
    # model sonuçları: (dosya, fonksiyon, başlangıç satırı) ve yedek olarak (dosya, fonksiyon)
    res_exact, res_loose = {}, {}
    for r in results or []:
        res_exact[(r.get("file"), r.get("function"), r.get("start_line"))] = r
        res_loose.setdefault((r.get("file"), r.get("function")), r)

    records = []
    for f in findings:
        sec = f.get("security_relevant", True)
        hit = by_key.get((f["file"], f["line"], f["type"], f["tool"]))
        g, no, gf = hit if hit else (None, None, {})
        reaches = gf.get("input_reaches")
        model = {"durum": None}
        if not sec:
            model["durum"] = "guvenlik_disi"
        elif results is None:
            model["durum"] = "model_calismadi"
            model["aciklama"] = args.model_note or "Model adımı çalıştırılmadı."
        else:
            r = None
            if g is not None:
                r = res_exact.get((g["file"], g["function"], g.get("start_line"))) or \
                    res_loose.get((g["file"], g["function"]))
            b = None
            if r is not None:
                b = next((x for x in r.get("bulgular", []) if x.get("no") == no), None)
            if b is None:
                model["durum"] = "model_hatasi" if r is not None else "not_analyzed"
                model["aciklama"] = (r or {}).get("reason") or "Bu bulgu için model sonucu yok."
            else:
                model.update({
                    "durum": b.get("rapor_durumu") or "belirsiz",
                    "gercek_acik": b.get("gercek_acik"),
                    "acik_turu": b.get("acik_turu"),
                    "acik_turu_adi": cwe_name(b.get("acik_turu"), db),
                    "bagimsiz_cwe": b.get("bagimsiz_cwe"),
                    "kod_kaniti": b.get("kod_kaniti"),
                    "aciklama": b.get("aciklama"),
                    "guven": b.get("guven"),
                    "dogrulayici_notu": b.get("dogrulayici_notu"),
                })
                if r.get("status") in ("model_hatasi", "not_analyzed"):
                    model["hatalar"] = r.get("errors", [])
        decision = model.get("gercek_acik")
        records.append({
            "oncelik": priority(model["durum"], decision, reaches, sec),
            "file": f["file"],
            "language": f.get("language"),
            "line": f["line"],
            "function": f.get("function"),
            "type": f["type"],
            "tool": f["tool"],
            "cwe": f.get("cwe"),
            "cwe_adi": cwe_name(f.get("cwe"), db),
            "message": f.get("message"),
            "security_relevant": sec,
            "input_reaches": reaches,
            "input_flow": gf.get("input_flow", []),
            "code_context": f.get("code_context"),
            "call_chain_path": (g or {}).get("call_chain", [{}])[0].get("path") if (g or {}).get(
                "call_chain") else None,
            "model": model,
        })
    records.sort(key=lambda r: (PRIORITIES.index(r["oncelik"]), r["file"], r["line"], r["type"]))

    files = count_files(args.target)
    funcs_model = len([r for r in (results or []) if not r.get("status")])
    funcs_failed = len([r for r in (results or []) if r.get("status") == "model_hatasi"])
    sec_records = [r for r in records if r["security_relevant"]]
    summary = {
        "dosya_sayisi": sum(files.values()),
        "dosya_dile_gore": {LANG_NAMES.get(k, k): v for k, v in sorted(files.items())},
        "bulgu_sayisi": len(records),
        "guvenlikle_ilgili": len(sec_records),
        "guvenlikle_ilgisiz": len(records) - len(sec_records),
        "oncelige_gore": {p: sum(1 for r in records if r["oncelik"] == p) for p in PRIORITIES},
        "dile_gore": dict(Counter(LANG_NAMES.get(r["language"], r["language"] or "?")
                                  for r in sec_records)),
        "cwe_ye_gore": [{"cwe": c or "yok", "ad": cwe_name(c, db), "sayi": n} for c, n in
                        Counter(r["cwe"] for r in sec_records).most_common()],
        "model_durumuna_gore": dict(Counter(r["model"]["durum"] for r in sec_records)),
    }
    static_s = args.static_seconds or 0.0
    model_s = args.model_seconds or 0.0
    return {
        "rapor_surumu": 1,
        "olusturma": datetime.datetime.now().isoformat(timespec="seconds"),
        "hedef": args.target.replace("\\", "/"),  # rapordaki diğer yollar gibi "/" ile
        "model": {
            "durum": args.model_state,
            "not": args.model_note,
            "ad": args.model_name,
            "analiz_edilen_fonksiyon": funcs_model,
            "model_hatasi_fonksiyon": funcs_failed,
        },
        "sureler_saniye": {"statik": round(static_s, 1), "model": round(model_s, 1),
                           "toplam": round(static_s + model_s, 1)},
        "ozet": summary,
        "bulgular": records,
    }


# ---------------------------------------------------------------- HTML

CSS = """
:root{--bg:#f6f7f9;--card:#fff;--ink:#1d2330;--muted:#5d6675;--line:#dfe3ea;
--hi:#b42318;--hi-bg:#fde8e7;--mid:#9a5b00;--mid-bg:#fff2d6;--lo:#2f6f3e;--lo-bg:#e3f4e7;
--info:#4a5568;--info-bg:#eceff3;--code:#f2f4f7;--mark:#fff4b8}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 "Segoe UI",system-ui,
-apple-system,Roboto,Arial,sans-serif}
main{max-width:1100px;margin:0 auto;padding:24px 16px 64px}
h1{font-size:26px;margin:0 0 4px}h2{font-size:19px;margin:32px 0 12px}
h3{font-size:16px;margin:0}
.muted{color:var(--muted)}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px;
margin:12px 0}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px}
.stat{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px}
.stat b{display:block;font-size:24px}
.stat span{color:var(--muted);font-size:13px}
table{border-collapse:collapse;width:100%}
td,th{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:13px;color:var(--muted);font-weight:600}
.badge{display:inline-block;padding:1px 8px;border-radius:999px;font-size:12px;font-weight:600;
white-space:nowrap}
.p-yuksek{background:var(--hi-bg);color:var(--hi)}.p-orta{background:var(--mid-bg);color:var(--mid)}
.p-dusuk{background:var(--lo-bg);color:var(--lo)}.p-bilgi{background:var(--info-bg);color:var(--info)}
.finding{border-left:5px solid var(--line);background:var(--card)}
.f-yuksek{border-left-color:var(--hi)}.f-orta{border-left-color:var(--mid)}
.f-dusuk{border-left-color:var(--lo)}.f-bilgi{border-left-color:var(--info)}
.head{display:flex;flex-wrap:wrap;gap:8px;align-items:center;justify-content:space-between}
.loc{font-family:Consolas,"Cascadia Mono",monospace;font-size:14px}
pre{background:var(--code);border-radius:8px;padding:10px;overflow-x:auto;margin:8px 0;
font:13px/1.45 Consolas,"Cascadia Mono",monospace}
pre .hl{background:var(--mark);display:inline-block;min-width:100%}
.kv{display:grid;grid-template-columns:150px minmax(0,1fr);gap:4px 12px;margin-top:8px}
.kv dt{color:var(--muted)}.kv dd{margin:0;min-width:0;overflow-wrap:anywhere}
.loc,.head>div{overflow-wrap:anywhere;min-width:0}
@media (max-width:600px){.kv{grid-template-columns:minmax(0,1fr)}.kv dt{margin-top:6px}}
ol.flow{margin:6px 0;padding-left:22px}ol.flow li{margin:2px 0}
ol.flow code,.inline{font-family:Consolas,monospace;font-size:13px;background:var(--code);
padding:0 4px;border-radius:4px}
details summary{cursor:pointer;color:var(--muted);font-size:13px}
.note{border-left:4px solid var(--mid);background:var(--mid-bg)}
.warn{border-left:4px solid var(--hi);background:var(--hi-bg)}
nav a{margin-right:12px}
@media print{details{display:none}.finding{break-inside:avoid}}
"""


def e(x):
    return html.escape("" if x is None else str(x))


def snippet(code_context, line, around=4):
    if not code_context:
        return ""
    rows = []
    for raw in code_context.splitlines():
        m = re.match(r"^\s*(\d+) \|", raw)
        if m:
            rows.append((int(m.group(1)), raw))
    near = [(n, r) for n, r in rows if abs(n - line) <= around] or rows[:2 * around + 1]
    out = []
    for n, r in near:
        out.append(f'<span class="hl">{e(r)}</span>' if n == line else e(r))
    return "<pre>" + "\n".join(out) + "</pre>"


def cwe_html(cwe, name):
    if not cwe:
        return '<span class="muted">CWE yok</span>'
    return f"<b>{e(cwe)}</b>" + (f" — {e(name)}" if name else "")


def finding_html(i, r):
    m = r["model"]
    p = r["oncelik"]
    parts = [f'<div class="card finding f-{p}" id="b{i}">',
             '<div class="head"><div>',
             f'<span class="badge p-{p}">{PRIORITY_LABELS[p]}</span> ',
             f'<span class="loc">{e(r["file"])}:{r["line"]}</span>'
             f'<span class="muted"> · {e(r["function"] or "fonksiyon dışı")}'
             f' · {e(LANG_NAMES.get(r["language"], r["language"]))}</span></div>',
             f'<div>{cwe_html(r["cwe"], r["cwe_adi"])}</div></div>']
    parts.append(snippet(r["code_context"], r["line"]))
    parts.append('<dl class="kv">')
    parts.append(f'<dt>Statik bulgu</dt><dd><span class="inline">{e(r["type"])}</span> '
                 f'({e(r["tool"])}): {e(r["message"])}</dd>')
    if r["security_relevant"]:
        reach = {True: "Evet — dışarıdan gelen veri bu satıra ulaşıyor",
                 False: "Hayır — girdi var ama bu satıra ulaşmıyor",
                 None: "Bilinmiyor (4 çağrı seviyesi içinde girdi kaynağı bulunamadı)"}[
            r["input_reaches"]]
        parts.append(f"<dt>Girdi ulaşıyor mu</dt><dd>{reach}</dd>")
        if r["input_flow"]:
            steps = "".join(
                f'<li><span class="loc">{e(s.get("file"))}:{e(s.get("line"))}</span> '
                f'<span class="muted">{e(s.get("function"))}</span> — {e(s.get("step"))}'
                f'<br><code>{e(s.get("code"))}</code></li>' for s in r["input_flow"])
            parts.append(f'<dt>Girdinin yolu</dt><dd><ol class="flow">{steps}</ol></dd>')
        elif r["call_chain_path"]:
            parts.append(f'<dt>Çağrı zinciri</dt><dd>{e(" → ".join(r["call_chain_path"]))}</dd>')
    label = MODEL_LABELS.get(m["durum"], m["durum"])
    parts.append(f"<dt>Model kararı</dt><dd><b>{e(label)}</b>")
    if m.get("guven"):
        parts.append(f' <span class="muted">(güven: {e(m["guven"])})</span>')
    if m.get("acik_turu") and m.get("acik_turu") != r["cwe"]:
        parts.append(f"<br>Modelin CWE'si: {cwe_html(m['acik_turu'], m.get('acik_turu_adi'))}")
    parts.append("</dd>")
    if m.get("aciklama"):
        parts.append(f"<dt>Açıklama</dt><dd>{e(m['aciklama'])}</dd>")
    if m.get("kod_kaniti"):
        parts.append(f'<dt>Modelin kanıtı</dt><dd><code class="inline">{e(m["kod_kaniti"])}</code></dd>')
    if m.get("dogrulayici_notu"):
        parts.append(f"<dt>Doğrulayıcı</dt><dd>{e(m['dogrulayici_notu'])}</dd>")
    if m.get("hatalar"):
        parts.append(f"<dt>Model hataları</dt><dd>{'<br>'.join(e(x) for x in m['hatalar'])}</dd>")
    parts.append("</dl>")
    if r["code_context"]:
        parts.append(f"<details><summary>Fonksiyonun tamamı</summary><pre>{e(r['code_context'])}</pre>"
                     "</details>")
    parts.append("</div>")
    return "".join(parts)


def fmt_seconds(s):
    s = float(s or 0)
    return f"{s:.1f} sn" if s < 90 else f"{s / 60:.1f} dk"


def render_html(rep):
    o, mdl, t = rep["ozet"], rep["model"], rep["sureler_saniye"]
    pr = o["oncelige_gore"]
    out = ['<!doctype html><html lang="tr"><head><meta charset="utf-8">',
           '<meta name="viewport" content="width=device-width,initial-scale=1">',
           f"<title>vuln-agent raporu — {e(rep['hedef'])}</title><style>{CSS}</style></head><body><main>",
           "<h1>Güvenlik açığı raporu</h1>",
           f'<p class="muted">Hedef: <span class="loc">{e(rep["hedef"])}</span> · '
           f"Oluşturma: {e(rep['olusturma'])} · vuln-agent (statik analiz + yerel model)</p>"]
    if mdl["durum"] == "calisti":
        extra = f", {mdl['model_hatasi_fonksiyon']} fonksiyonda model hatası (statik bulgu aynen)" \
            if mdl["model_hatasi_fonksiyon"] else ""
        out.append(f'<div class="card"><b>Model doğrulaması yapıldı</b>: {e(mdl["ad"])}, '
                   f"{mdl['analiz_edilen_fonksiyon']} fonksiyon{e(extra)}.</div>")
    else:
        out.append(f'<div class="card warn"><b>Model doğrulaması YAPILMADI.</b> {e(mdl["not"])} '
                   "Rapor sadece statik analiz sonuçlarını içeriyor; öncelik veri akışına "
                   "(girdi bu satıra ulaşıyor mu) göre belirlendi.</div>")
    out.append('<nav class="muted">' + "".join(
        f'<a href="#oncelik-{p}">{PRIORITY_LABELS[p]} ({pr[p]})</a>' for p in PRIORITIES) + "</nav>")
    out.append("<h2>Özet</h2><div class=\"grid\">")
    langs = ", ".join(f"{k} {v}" for k, v in o["dosya_dile_gore"].items()) or "—"
    for val, lab in ((o["dosya_sayisi"], f"taranan dosya ({langs})"),
                     (o["guvenlikle_ilgili"], "güvenlikle ilgili bulgu"),
                     (pr["yuksek"], "yüksek öncelik"),
                     (fmt_seconds(t["toplam"]),
                      f"toplam süre (statik {fmt_seconds(t['statik'])}, model {fmt_seconds(t['model'])})")):
        out.append(f'<div class="stat"><b>{e(val)}</b><span>{e(lab)}</span></div>')
    out.append("</div>")
    out.append('<div class="grid"><div class="card"><h3>Dile göre</h3><table>')
    out.append("".join(f"<tr><td>{e(k)}</td><td>{v}</td></tr>" for k, v in o["dile_gore"].items())
               or "<tr><td class='muted'>bulgu yok</td></tr>")
    out.append('</table></div><div class="card"><h3>Önceliğe göre</h3><table>')
    out.append("".join(f'<tr><td><span class="badge p-{p}">{PRIORITY_LABELS[p]}</span></td>'
                       f"<td>{pr[p]}</td></tr>" for p in PRIORITIES))
    out.append('</table></div></div><div class="card"><h3>CWE\'ye göre (güvenlikle ilgili bulgular)</h3>'
               "<table><tr><th>CWE</th><th>Ad</th><th>Bulgu</th></tr>")
    out.append("".join(f"<tr><td><b>{e(c['cwe'])}</b></td><td>{e(c['ad'] or '')}</td>"
                       f"<td>{c['sayi']}</td></tr>" for c in o["cwe_ye_gore"]))
    out.append("</table></div>")
    out.append('<div class="card note"><b>Öncelik nasıl belirlendi:</b> model "açık" dediyse '
               "<b>yüksek</b>, \"açık değil\" dediyse <b>düşük</b> (bulgu yine raporda kalır). "
               "Modelin kararı yoksa (belirsiz, hata ya da model çalışmadı) veri akışına bakılır: "
               "dışarıdan gelen veri satıra ulaşıyorsa <b>yüksek</b>, bilinmiyorsa <b>orta</b>, "
               "ulaşmıyorsa <b>düşük</b>. Güvenlikle ilgisiz uyarılar (kod stili vb.) "
               "<b>bilgi</b>.</div>")
    for p in PRIORITIES:
        items = [r for r in rep["bulgular"] if r["oncelik"] == p]
        out.append(f'<h2 id="oncelik-{p}">{PRIORITY_LABELS[p]} öncelik ({len(items)})</h2>')
        if not items:
            out.append('<p class="muted">Bulgu yok.</p>')
        for i, r in enumerate(items):
            out.append(finding_html(f"{p}{i}", r))
    out.append('<p class="muted">Bu rapor "bakılması gereken yerleri" gösterir; her bulgu kesin açık '
               "değildir. Statik analiz ve model hata yapabilir.</p></main></body></html>")
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser(description="Birleşik rapor (rapor.json + rapor.html)")
    ap.add_argument("--target", required=True)
    ap.add_argument("--findings", required=True)
    ap.add_argument("--functions", required=True)
    ap.add_argument("--model-results")
    ap.add_argument("--model-state", choices=("calisti", "atlandi", "hata"), required=True)
    ap.add_argument("--model-note", default="")
    ap.add_argument("--model-reason", choices=sorted(MODEL_REASONS),
                    help="Model adımı neden atlandı (run.ps1); --model-note'u doldurur")
    ap.add_argument("--model-detail", default="")
    ap.add_argument("--model-name", default="")
    ap.add_argument("--static-seconds", type=float, default=0.0)
    ap.add_argument("--model-seconds", type=float, default=0.0)
    ap.add_argument("--out-json", required=True)
    ap.add_argument("--out-html", required=True)
    args = ap.parse_args()
    if args.model_reason and not args.model_note:
        args.model_note = MODEL_REASONS[args.model_reason].format(detail=args.model_detail)
    if args.model_state != "calisti":
        args.model_results = None  # yarım kalmış bir sonuç dosyası karıştırılmasın
    rep = build(args)
    Path(args.out_json).write_text(json.dumps(rep, indent=2, ensure_ascii=False),
                                   encoding="utf-8", newline="\n")
    Path(args.out_html).write_text(render_html(rep), encoding="utf-8", newline="\n")
    o = rep["ozet"]
    print(f"Rapor: {o['bulgu_sayisi']} bulgu ({o['guvenlikle_ilgili']} guvenlikle ilgili); "
          f"oncelik: " + ", ".join(f"{k} {v}" for k, v in o["oncelige_gore"].items()))


if __name__ == "__main__":
    main()
