# vuln-agent: tek komutla tarama + model dogrulamasi + rapor (Windows, PowerShell 5.1+).
#
#   powershell -ExecutionPolicy Bypass -File .\run.ps1 -Target .\examples
#   powershell -ExecutionPolicy Bypass -File .\run.ps1 -Target .\examples -NoModel   # sadece statik, saniyeler
#
# Adimlar:
#   1) Statik analiz      analysis\scan.py      -> <OutDir>\findings.json, functions.json
#   2) Model dogrulamasi  agent\run.py (tum fonksiyonlar, yerel Ollama modeli)
#                         -> <OutDir>\model_results.json
#      Ollama calismiyorsa, model yuklu degilse ya da -NoModel verildiyse bu adim atlanir;
#      rapor sadece statik sonuclarla uretilir ve bu raporda acikca yazar.
#   3) Rapor              agent\report.py       -> <OutDir>\rapor.json, rapor.html
#
# Secenekler:
#   -Target     Taranacak klasor veya dosya (zorunlu)
#   -NoModel    Model adimini atla
#   -OutDir     Cikti klasoru (varsayilan: rapor, proje klasorunun icinde)
#   -Model      Ollama model adi (varsayilan: VULN_AGENT_MODEL ya da qwen2.5-coder:7b)
#   -OllamaUrl  Ollama adresi (varsayilan: http://127.0.0.1:11434)
#   -Open       Bitince rapor.html'i varsayilan tarayicida ac
#
# Not: Bu dosya bilerek sadece ASCII karakter icerir (PowerShell 5.1 BOM'suz .ps1
# dosyalarini ANSI okur). Turkce metinler Python tarafinda uretilir.

param(
    [Parameter(Mandatory = $true)][string]$Target,
    [switch]$NoModel,
    [string]$OutDir = "rapor",
    [string]$Model = "",
    [string]$OllamaUrl = "",
    [switch]$Open
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Fail([string]$msg) {
    Write-Host "HATA: $msg" -ForegroundColor Red
    exit 1
}

function Step([string]$msg) {
    Write-Host ""
    Write-Host "== $msg" -ForegroundColor Cyan
}

# Hedefi, betigin calistirildigi klasore gore cozumle (proje kokune gecmeden once)
if (-not (Test-Path -LiteralPath $Target)) { Fail "Hedef bulunamadi: $Target" }
$targetFull = (Resolve-Path -LiteralPath $Target).Path
$root = $PSScriptRoot
Set-Location -LiteralPath $root
# Proje icindeyse goreli yol kullan (raporda ve JSON'da yollar kisa ve "/" ile kalsin)
$tgt = $targetFull
if ($targetFull.StartsWith($root + '\', [StringComparison]::OrdinalIgnoreCase)) {
    $tgt = $targetFull.Substring($root.Length + 1)
}

$py = Join-Path $root '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $py)) {
    Fail "Python sanal ortami yok. Once kurulum: powershell -ExecutionPolicy Bypass -File .\setup_offline.ps1"
}

if (-not [IO.Path]::IsPathRooted($OutDir)) { $OutDir = Join-Path $root $OutDir }
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$findings = Join-Path $OutDir 'findings.json'
$functions = Join-Path $OutDir 'functions.json'
$modelResults = Join-Path $OutDir 'model_results.json'
$reportJson = Join-Path $OutDir 'rapor.json'
$reportHtml = Join-Path $OutDir 'rapor.html'
foreach ($f in @($findings, $functions, $modelResults, $reportJson, $reportHtml)) {
    if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force }
}

$env:PYTHONUTF8 = '1'
if ($Model) { $env:VULN_AGENT_MODEL = $Model }
if ($OllamaUrl) { $env:VULN_AGENT_OLLAMA_URL = $OllamaUrl }
$modelName = $env:VULN_AGENT_MODEL
if (-not $modelName) { $modelName = 'qwen2.5-coder:7b' }
$ollama = $env:VULN_AGENT_OLLAMA_URL
if (-not $ollama) { $ollama = 'http://127.0.0.1:11434' }
$ollama = $ollama.TrimEnd('/')

$total = [Diagnostics.Stopwatch]::StartNew()
$inv = [Globalization.CultureInfo]::InvariantCulture

# ---- 1) Statik analiz ----
Step "1/3 Statik analiz: $tgt"
$sw = [Diagnostics.Stopwatch]::StartNew()
$ErrorActionPreference = 'Continue'
& $py analysis\scan.py $tgt -o $findings --functions-output $functions
$code = $LASTEXITCODE
$ErrorActionPreference = 'Stop'
if ($code -ne 0) { Fail "Statik analiz basarisiz (kod $code)." }
$staticSeconds = $sw.Elapsed.TotalSeconds
Write-Host ("   Sure: {0:N1} sn" -f $staticSeconds)

# ---- 2) Model dogrulamasi ----
Step "2/3 Model dogrulamasi"
$modelState = 'atlandi'
$reason = ''
$detail = ''
$modelSeconds = 0.0
if ($NoModel) {
    $reason = 'no_model_flag'
    Write-Host "   -NoModel: model adimi atlaniyor (sadece statik sonuclar raporlanacak)."
} else {
    $tags = $null
    try {
        $tags = Invoke-RestMethod -Uri "$ollama/api/tags" -TimeoutSec 5
    } catch {
        $reason = 'ollama_down'
        $detail = $ollama
        Write-Host "   Ollama'ya ulasilamadi ($ollama): model adimi atlaniyor." -ForegroundColor Yellow
    }
    if ($tags) {
        $names = @($tags.models | ForEach-Object { $_.name })
        $found = ($names -contains $modelName) -or ($names -contains ($modelName + ':latest'))
        if (-not $found) {
            $reason = 'model_missing'
            $detail = $modelName
            Write-Host "   Model yuklu degil: $modelName (yuklu: $($names -join ', ')). Model adimi atlaniyor." -ForegroundColor Yellow
        }
    }
    if (-not $reason) {
        # (PowerShell 5.1'de ConvertFrom-Json diziyi tek nesne dondurur; sayimi Python yapsin)
        $n = [int](& $py -c "import json,sys; print(sum(1 for g in json.load(open(sys.argv[1], encoding='utf-8')) if g.get('code_context')))" $functions)
        Write-Host ("   Model: {0}, {1} fonksiyon. Tahmini sure: ~{2:N0} dk (fonksiyon basina ~35 sn)." -f $modelName, $n, ($n * 35 / 60))
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $ErrorActionPreference = 'Continue'
        & $py -u -m agent.run --input $functions --output $modelResults --limit 0
        $code = $LASTEXITCODE
        $ErrorActionPreference = 'Stop'
        $modelSeconds = $sw.Elapsed.TotalSeconds
        if ($code -eq 0 -and (Test-Path -LiteralPath $modelResults)) {
            $modelState = 'calisti'
            Write-Host ("   Sure: {0:N1} dk" -f ($modelSeconds / 60))
        } else {
            $modelState = 'hata'
            $reason = 'model_failed'
            $detail = "agent.run cikis kodu $code"
            Write-Host "   Model adimi hata verdi (kod $code): rapor sadece statik sonuclarla uretilecek." -ForegroundColor Yellow
        }
    }
}

# ---- 3) Rapor ----
Step "3/3 Rapor"
$reportArgs = @('-m', 'agent.report', '--target', $tgt, '--findings', $findings,
    '--functions', $functions, '--model-state', $modelState, '--model-name', $modelName,
    # InvariantCulture: Turkce Windows'ta '{0:F1}' -f 0.3 -> "0,3" olur, Python okuyamaz
    '--static-seconds', $staticSeconds.ToString('F1', $inv), '--model-seconds', $modelSeconds.ToString('F1', $inv),
    '--out-json', $reportJson, '--out-html', $reportHtml)
if ($modelState -eq 'calisti') { $reportArgs += @('--model-results', $modelResults) }
# --ad=deger bicimi: PowerShell 5.1 bos string argumani native programa hic gecirmez
if ($reason) { $reportArgs += @("--model-reason=$reason", "--model-detail=$detail") }
$ErrorActionPreference = 'Continue'
& $py @reportArgs
$code = $LASTEXITCODE
$ErrorActionPreference = 'Stop'
if ($code -ne 0) { Fail "Rapor uretilemedi (kod $code)." }

Write-Host ""
Write-Host ("Bitti ({0:N1} dk). Rapor:" -f $total.Elapsed.TotalMinutes) -ForegroundColor Green
Write-Host "   $reportHtml"
Write-Host "   $reportJson"
Write-Host "Acmak icin:  start `"$reportHtml`""
if ($Open) { Invoke-Item -LiteralPath $reportHtml }
