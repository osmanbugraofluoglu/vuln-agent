/*
 * UYARI: Bu dosya BİLEREK güvenlik açıkları içerir.
 * "Zor" örnek: hatalar kullanıcı girdisine bağlı ve fonksiyonlara dağılmış.
 * Amaç: statik analizin (cppcheck) sınırlarını göstermek.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* 1) Buffer overflow (fonksiyonlar arası):
 *    Kullanıcıdan gelen isim uzunluğu kontrol edilmeden 16 byte'lık
 *    diziye kopyalanıyor. Hata bu fonksiyonda değil, çağıranda. */
void save_name(const char *name)
{
    char buf[16];
    strcpy(buf, name); // VULN CWE-120
    printf("Kaydedildi: %s\n", buf);
}

/* 2) Format string açığı: kullanıcı girdisi doğrudan printf'e veriliyor.
 *    Saldırgan "%x %x %n" yazarak belleği okuyabilir/yazabilir. */
void log_message(const char *msg)
{
    printf(msg); // VULN CWE-134
}

/* 3) Komut enjeksiyonu: kullanıcı girdisi kabuk komutuna ekleniyor.
 *    Girdi "dosya.txt; rm -rf ~" olursa ikinci komut da çalışır. */
void show_file(const char *filename)
{
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "cat %s", filename);
    system(cmd); // VULN CWE-78
}

/* 4) Tamsayı taşması: count çok büyükse count * sizeof(int) taşar,
 *    malloc küçük bir alan ayırır, döngü ise dışına yazar. */
int *make_array(unsigned int count)
{
    int *arr = malloc(count * sizeof(int)); // VULN CWE-190
    if (arr == NULL)
        return NULL;
    for (unsigned int i = 0; i < count; i++)
        arr[i] = 0;
    return arr;
}

/* 5) Kullanıcı kontrollü indeks: index için alt/üst sınır kontrolü yok. */
int get_score(int index)
{
    int scores[5] = {10, 20, 30, 40, 50};
    return scores[index]; // VULN CWE-129
}

int main(void)
{
    char input[256];
    int index;
    unsigned int count;

    if (fgets(input, sizeof(input), stdin) == NULL)
        return 1;
    input[strcspn(input, "\n")] = '\0';

    save_name(input);
    log_message(input);
    show_file(input);

    if (scanf("%u %d", &count, &index) != 2)
        return 1;
    free(make_array(count));
    printf("%d\n", get_score(index));
    return 0;
}
