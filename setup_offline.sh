#!/usr/bin/env bash
# İnternetsiz kurulum.
#   1) Sistem paketleri (cppcheck, python3.14-venv ve bağımlılıkları) -> vendor/debs/
#   2) Python paketleri (tree-sitter)                                  -> vendor/wheels/
# Hiçbir adım internete bağlanmaz. Hedef: Ubuntu 26.04 (amd64), python3.14 = 3.14.4-1ubuntu0.2
set -euo pipefail
cd "$(dirname "$0")"

# ---- 1) Sistem paketleri ----
if command -v cppcheck >/dev/null && python3 -c "import ensurepip" 2>/dev/null; then
    echo "[1/2] cppcheck ve python3-venv zaten kurulu, atlanıyor."
else
    echo "[1/2] Sistem paketleri vendor/debs/ içinden kuruluyor (sudo şifresi istenebilir)..."
    # apt dosyaları "_apt" kullanıcısıyla okur. Ev klasörü (ör. /home/osman, izin 750)
    # ona kapalı olduğu için .deb'leri herkesin okuyabileceği geçici bir klasöre kopyala.
    DEB_TMP=$(mktemp -d /tmp/vuln-agent-debs.XXXXXX)
    trap 'rm -rf "$DEB_TMP"' EXIT
    cp vendor/debs/*.deb vendor/debs/SHA256SUMS "$DEB_TMP"/
    chmod 755 "$DEB_TMP"
    chmod 644 "$DEB_TMP"/*
    (cd "$DEB_TMP" && sha256sum --quiet -c SHA256SUMS)
    if ! sudo -u _apt test -r "$DEB_TMP/$(ls "$DEB_TMP" | grep -m1 '\.deb$')"; then
        echo "HATA: _apt kullanıcısı $DEB_TMP içindeki paketleri okuyamıyor." >&2
        exit 1
    fi
    # apt'yi depolardan yalıt: boş kaynak listesi + boş paket listesi dizini.
    # Böylece apt internet deposu bilmez, SADECE verilen yerel .deb'leri görür.
    # (Yalıtmadan çalıştırınca apt aynı sürümü depoda da bildiği için önce
    #  archive.ubuntu.com'u dener; ağ açık bir makinede paketleri internetten indirir.)
    # Eksik bağımlılık olursa internete gitmez, hata verip hiçbir şey kurmadan durur.
    # Not: --no-download KULLANILMAZ, apt yerel .deb'leri de reddediyor.
    APT_EMPTY="$DEB_TMP/apt-empty"
    mkdir -p "$APT_EMPTY/sources.list.d" "$APT_EMPTY/lists/partial"
    sudo apt-get install -y \
        -o Dir::Etc::SourceList=/dev/null \
        -o Dir::Etc::SourceParts="$APT_EMPTY/sources.list.d" \
        -o Dir::State::Lists="$APT_EMPTY/lists" \
        -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= \
        "$DEB_TMP"/*.deb
fi
cppcheck --version

# ---- 2) Python paketleri ----
echo "[2/2] Python paketleri vendor/wheels/ içinden kuruluyor..."
python3 -m venv .venv
.venv/bin/python -m pip install --no-index --find-links vendor/wheels \
    --require-hashes -r requirements.txt
.venv/bin/python -c "import tree_sitter, tree_sitter_c, tree_sitter_java, tree_sitter_c_sharp; print('tree-sitter hazır')"
echo "Kullanım: .venv/bin/python analysis/scan.py examples/"
