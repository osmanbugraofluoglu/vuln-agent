# Internetsiz kurulum (Windows, PowerShell 5.1+). Yonetici yetkisi ISTEMEZ.
#   1) vendor\windows\SHA256SUMS ozet kontrolu (Python yukleyicisi + MSI + wheel'ler)
#   2) Python 3.14 bulunur; yoksa vendor\windows\python-3.14.7-amd64.exe ile yonetici
#      istemeden, sessizce vendor\tools\python'a kurulur. Sonra sanal ortam (.venv)
#      + tree-sitter paketleri                              <- vendor\windows\wheels
#   3) cppcheck 2.19.0 MSI'i kurulmadan acilir              -> vendor\tools\cppcheck
# Hicbir adim internete baglanmaz. Bilgisayarda Python kurulu olmasi GEREKMEZ.
#
# Test: VULN_AGENT_FORCE_BUNDLED_PY=1 ise kurulu Python aranmaz, paketteki kullanilir
# (Python'u kaldirmadan yukleyici yolunu denemek icin).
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
$PyInstaller = Join-Path $Vendor 'python-3.14.7-amd64.exe'
$BundledDir  = Join-Path $PSScriptRoot 'vendor\tools\python'
$BundledPy   = Join-Path $BundledDir 'python.exe'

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
    if ($env:VULN_AGENT_FORCE_BUNDLED_PY -eq '1') {
        Write-Host '      VULN_AGENT_FORCE_BUNDLED_PY=1: kurulu Python aranmiyor, paketteki kullanilacak.'
    } else {
        if (Get-Command py -ErrorAction SilentlyContinue) {
            & py -3.14 -c "import sys" 2>$null
            if ($LASTEXITCODE -eq 0) { $py = @('py', '-3.14') }
        }
        if (-not $py -and (Get-Command python -ErrorAction SilentlyContinue)) {
            $v = & python -c "import sys; print('%d.%d' % sys.version_info[:2])" 2>$null
            if ($LASTEXITCODE -eq 0 -and $v -eq '3.14') { $py = @('python') }
        }
    }
    if (-not $py) {
        # Kurulu Python 3.14 yok: paketteki yukleyiciyle proje klasorune kur.
        # InstallAllUsers=0 -> sadece bu kullanici, yonetici (UAC) istemez.
        # PrependPath=0, Include_launcher=0, AssociateFiles=0, Shortcuts=0 -> PATH'e,
        # py baslaticisina, dosya iliskilerine ve Baslat menusune dokunmaz.
        if (-not (Test-Path -LiteralPath $BundledPy)) {
            if (-not (Test-Path -LiteralPath $PyInstaller)) { Fail "Python 3.14 yok ve yukleyici bulunamadi: $PyInstaller" }
            # Ayni surum zaten kuruluysa yukleyici yeni kopya kurmaz, mevcut kurulumu degistirmeye
            # (onarma / bilesen kaldirma) gecer. Buna izin verme.
            $uninst = @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall',
                        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall')
            $same = Get-ChildItem $uninst -ErrorAction SilentlyContinue | ForEach-Object {
                $p = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
                if ($p -and ($p.PSObject.Properties.Name -contains 'DisplayName') -and
                    $p.DisplayName -eq 'Python 3.14.7 (64-bit)') { $p.DisplayName } } | Select-Object -First 1
            if ($same) {
                Fail ("$same bu bilgisayarda zaten kurulu; yukleyici mevcut kurulumu degistirebilecegi icin " +
                      "calistirilmadi. VULN_AGENT_FORCE_BUNDLED_PY ayarliysa kaldirin; degilse py -3.14 / python'un " +
                      "calistigini kontrol edin.")
            }
            Write-Host '      Python 3.14 bulunamadi; paketteki yukleyiciyle sessizce kuruluyor -> vendor\tools\python'
            New-Item -ItemType Directory -Force -Path (Split-Path $BundledDir) | Out-Null
            $pyLog = Join-Path $PSScriptRoot 'vendor\tools\python-install.log'
            $instArgs = @('/quiet', 'InstallAllUsers=0', 'PrependPath=0', 'Include_launcher=0',
                          'Include_test=0', 'AssociateFiles=0', 'Shortcuts=0',
                          "TargetDir=`"$BundledDir`"", '/log', "`"$pyLog`"")
            $proc = Start-Process -FilePath $PyInstaller -ArgumentList $instArgs -Wait -PassThru
            if ($proc.ExitCode -ne 0) { Fail "Python yukleyicisi basarisiz (kod $($proc.ExitCode)). Ayrinti: $pyLog" }
            if (-not (Test-Path -LiteralPath $BundledPy)) {
                Fail "Yukleyici bitti ama $BundledPy yok (ayni surum bu kullanicida baska yere kuruluysa yukleyici yeni kurulum yapmaz). Ayrinti: $pyLog"
            }
        } else {
            Write-Host '      Paketteki Python zaten vendor\tools\python icinde, yeniden kullaniliyor.'
        }
        $v = & $BundledPy -c "import sys; print('%d.%d' % sys.version_info[:2])"
        if ($LASTEXITCODE -ne 0 -or $v -ne '3.14') { Fail "vendor\tools\python calismiyor veya 3.14 degil: $v" }
        $py = @($BundledPy)
    }
    Write-Host "      Python: $($py -join ' ')"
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
