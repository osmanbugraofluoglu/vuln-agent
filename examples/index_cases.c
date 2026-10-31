/*
 * indexNoBoundCheck kuralı için etiketli test dosyası.
 * Satır sonundaki etiketler:
 *   VULN -> bu satırda gerçek bir açık var, araç işaretlemeli
 *   SAFE -> bu satır güvenli, araç işaretlememeli
 * Ölçmek için: python3 analysis/evaluate.py findings.json --type indexNoBoundCheck
 */
#include <stdio.h>
#include <stdlib.h>

static int table[4] = {1, 2, 3, 4};

/* ---------- Gerçek açıklar ---------- */

/* Parametre doğrudan indeks */
int lookup(int i)
{
    return table[i]; // VULN
}

/* scanf ile okunan değer indeks */
void read_and_store(void)
{
    int counts[10] = {0};
    int n;
    if (scanf("%d", &n) != 1)
        return;
    counts[n] = 1; // VULN
    printf("%d\n", counts[0]);
}

/* atoi ile dönüştürülen girdi indeks */
int from_string(const char *s)
{
    int k = atoi(s);
    return table[k]; // VULN
}

/* Kirli değişkenden türetilen indeks */
void set_next(char *buf, int pos)
{
    int j = pos + 1;
    buf[j] = '\0'; // VULN
}

/* Kontrol var ama kullanımdan SONRA */
int check_too_late(int i)
{
    int v = table[i]; // VULN
    if (i < 0 || i >= 4)
        return -1;
    return v;
}

/* Sadece eşitlik kontrolü: sınır kontrolü sayılmaz */
int only_equality(int i)
{
    if (i == -1)
        return 0;
    return table[i]; // VULN
}

/* Sadece üst sınır kontrolü: i negatifse yine taşar */
int only_upper(int i)
{
    if (i >= 4)
        return 0;
    return table[i]; // VULN
}

/* ---------- Güvenli durumlar ---------- */

/* İki yönlü kontrol + erken dönüş */
int checked_early(int i)
{
    if (i < 0 || i >= 4)
        return -1;
    return table[i]; // SAFE
}

/* Kontrolün içinde kullanım */
int checked_inside(int i)
{
    if (i >= 0 && i < 4)
        return table[i]; // SAFE
    return -1;
}

/* Döngü değişkeni, parametre ile sınırlanmış */
void zero_fill(int *a, int n)
{
    for (int i = 0; i < n; i++)
        a[i] = 0; // SAFE
}

/* Sabit indeks */
int first(void)
{
    return table[0]; // SAFE
}

/* Üçlü operatörle sınırlama */
int clamped(int i)
{
    return table[(i >= 0 && i < 4) ? i : 0]; // SAFE
}

/* Bit maskesi: i & 3 her zaman 0..3 arasıdır */
int masked(unsigned int i)
{
    return table[i & 3]; // SAFE
}

/* while ile sadece üst sınır: start signed, negatif verilirse table[-5] okunur.
 * (Önceki sürümde yanlışlıkla SAFE etiketlenmişti.) */
int walk(const char *s, int start)
{
    int sum = 0;
    while (start < 4) {
        sum += table[start]; // VULN
        start++;
    }
    return sum + (s != NULL);
}

/* Dizi tanımı (indeks değil, boyut) */
void vla(int n)
{
    if (n <= 0 || n > 100)
        return;
    char tmp[n]; // SAFE
    tmp[0] = 0; // SAFE
    printf("%c\n", tmp[0]);
}

/* ---------- signed / unsigned ayrımı ---------- */

/* size_t negatif olamaz: sadece üst sınır yeterli */
int by_size(size_t i)
{
    if (i >= 4)
        return 0;
    return table[i]; // SAFE
}

/* unsigned int, koşulun içinde üst sınır */
int by_unsigned(unsigned int i)
{
    if (i < 4)
        return table[i]; // SAFE
    return 0;
}

/* unsigned ama hiç kontrol yok */
int unsigned_unchecked(unsigned int i)
{
    return table[i]; // VULN
}

/* Sadece alt sınır kontrolü: büyük değerle taşar */
int only_lower(int i)
{
    if (i < 0)
        return 0;
    return table[i]; // VULN
}

/* scanf ile okunan signed değer, iki yönlü kontrol */
void read_checked(void)
{
    int n;
    if (scanf("%d", &n) != 1)
        return;
    if (n < 0 || n > 3)
        return;
    printf("%d\n", table[n]); // SAFE
}

/* Gövdede tanımlanan size_t, türetilmiş, sadece üst sınır */
int derived_size(size_t pos)
{
    size_t k = pos + 1;
    if (k >= 4)
        return 0;
    return table[k]; // SAFE
}

/* Ters yazılmış karşılaştırma: 0 <= i && 4 > i */
int reversed(int i)
{
    if (0 <= i && 4 > i)
        return table[i]; // SAFE
    return 0;
}
