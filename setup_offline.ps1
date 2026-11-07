# Internetsiz kurulum (Windows, PowerShell 5.1+). Yonetici yetkisi ISTEMEZ.
#   1) vendor\windows\SHA256SUMS ozet kontrolu (MSI + wheel'ler)
#   2) Python sanal ortami (.venv) + tree-sitter paketleri  <- vendor\windows\wheels
#   3) cppcheck 2.19.0 MSI'i kurulmadan acilir              -> vendor\tools\cppcheck
# Hicbir adim internete baglanmaz. Python 3.14 (x64) kurulu olmalidir.
#
# Kullanim (proje klasorunde):
#   powershell -ExecutionPolicy Bypass -File .\setup_offline.ps1
#
# Not: Bu dosya bilerek sadece ASCII karakter icerir. PowerShell 5.1, BOM'suz .ps1
# dosyalarini ANSI (Turkce Windows'ta cp1254) okur; Turkce karakterler bozulur.

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Set-Location -LiteralPath $PSScriptRoot

$Vendor      = Join-Path $PSScriptRoot 'vendor\windows'
$Wheels      = Join-Path $Vendor 'wheels'
$Msi         = Join-Path $Vendor 'cppcheck-2.19.0-x64-Setup.msi'
$ToolsDir    = Join-Path $PSScriptRoot 'vendor\tools\cppcheck'
$CppcheckExe = Join-Path $ToolsDir 'PFiles\Cppcheck\cppcheck.exe'
$VenvPython  = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
$CppcheckVer = 'Cppcheck 2.19.0'

function Fail([string]$msg) {
    Write-Host "HATA: $msg" -ForegroundColor Red
    exit 1
}

# ---- 1) Ozet kontrolu ----
Write-Host '[1/3] vendor\windows\SHA256SUMS kontrol ediliyor...'
$sums = Join-Path $Vendor 'SHA256SUMS'
if (-not (Test-Path -LiteralPath $sums)) { Fail "$sums bulunamadi." }
$checked = 0
foreach ($line in Get-Content -LiteralPath $sums) {
    if ($line.Trim() -eq '' -or $line.StartsWith('#')) { continue }
    if ($line -notmatch '^([0-9a-fA-F]{64})\s+\*?(.+)$') { Fail "SHA256SUMS satiri okunamadi: $line" }
    $expected = $Matches[1].ToLower()
    $file = Join-Path $Vendor ($Matches[2].Trim() -replace '/', '\')
    if (-not (Test-Path -LiteralPath $file)) { Fail "Dosya eksik: $file" }
    $actual = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLower()
    if ($actual -ne $expected) { Fail "Ozet uyusmuyor: $file`n  beklenen: $expected`n  bulunan : $actual" }
    $checked++
}
Write-Host "      $checked dosya dogrulandi."

# ---- 2) Python sanal ortami + paketler ----
Write-Host '[2/3] Python sanal ortami ve paketler (vendor\windows\wheels, internetsiz)...'
if (-not (Test-Path -LiteralPath $VenvPython)) {
    # Python 3.14'u bul: once py baslaticisi, sonra PATH'teki python
    $py = $null
    if (Get-Command py -ErrorAction SilentlyContinue) {
        & py -3.14 -c "import sys" 2>$null
        if ($LASTEXITCODE -eq 0) { $py = @('py', '-3.14') }
    }
    if (-not $py -and (Get-Command python -ErrorAction SilentlyContinue)) {
        $v = & python -c "import sys; print('%d.%d' % sys.version_info[:2])" 2>$null
        if ($LASTEXITCODE -eq 0 -and $v -eq '3.14') { $py = @('python') }
    }
    if (-not $py) { Fail 'Python 3.14 (x64) bulunamadi. python.org yukleyicisiyle kurun, sonra tekrar calistirin.' }
    $pyArgs = @()
    if ($py.Count -gt 1) { $pyArgs = $py[1..($py.Count - 1)] }
    & $py[0] @pyArgs -m venv .venv
    if ($LASTEXITCODE -ne 0) { Fail 'Sanal ortam (.venv) olusturulamadi.' }
} else {
    Write-Host '      .venv zaten var, yeniden kullaniliyor.'
}
# --no-index: pip internete hic bakmaz. --disable-pip-version-check: surum kontrolu icin de baglanmaz.
& $VenvPython -m pip install --no-index --disable-pip-version-check --find-links $Wheels `
    --require-hashes -r requirements-windows.txt
if ($LASTEXITCODE -ne 0) { Fail 'Paketler kurulamadi.' }
& $VenvPython -c "import tree_sitter, tree_sitter_c, tree_sitter_java, tree_sitter_c_sharp; print('      tree-sitter hazir')"
if ($LASTEXITCODE -ne 0) { Fail 'tree-sitter yuklenemedi.' }

# ---- 3) cppcheck (MSI kurulmadan klasore acilir) ----
Write-Host '[3/3] cppcheck...'
$have = $null
if (Test-Path -LiteralPath $CppcheckExe) { $have = (& $CppcheckExe --version) -join '' }
if ($have -eq $CppcheckVer) {
    Write-Host "      $have zaten vendor\tools\cppcheck icinde, atlaniyor."
} else {
    # msiexec /a = "administrative install": dosyalari sadece klasore acar, sisteme kurmaz,
    # kayit defterine / Program Files'a yazmaz, yonetici yetkisi istemez.
    New-Item -ItemType Directory -Force -Path $ToolsDir | Out-Null
    $log = Join-Path $PSScriptRoot 'vendor\tools\cppcheck-msiexec.log'
    $msiArgs = @('/a', "`"$Msi`"", '/qn', "TARGETDIR=`"$ToolsDir`"", '/L*v', "`"$log`"")
    $proc = Start-Process -FilePath 'msiexec.exe' -ArgumentList $msiArgs -Wait -PassThru
    if ($proc.ExitCode -ne 0) { Fail "msiexec /a basarisiz (kod $($proc.ExitCode)). Ayrinti: $log" }
    if (-not (Test-Path -LiteralPath $CppcheckExe)) { Fail "cppcheck.exe acilmadi: $CppcheckExe" }
    $have = (& $CppcheckExe --version) -join ''
    if ($have -ne $CppcheckVer) { Fail "Beklenen $CppcheckVer, bulunan: $have" }
    Write-Host "      $have -> vendor\tools\cppcheck"
}

Write-Host ''
Write-Host 'Kurulum tamam. Kullanim:'
Write-Host '  .\.venv\Scripts\python.exe analysis\scan.py examples\'
Write-Host '  .\.venv\Scripts\python.exe analysis\evaluate.py functions.json --src examples\'
