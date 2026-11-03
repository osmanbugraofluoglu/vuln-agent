/*
 * Veri akışı (input_reaches / input_flow) testi.
 * main dışarıdan veri alıyor (fgets, argv, getenv). Bazı fonksiyonlara bu veri
 * ulaşıyor, bazılarına ulaşmıyor (sabit değer veriliyor).
 * Satır sonu etiketleri: VULN (+ beklenen CWE) / SAFE.
 * Her fonksiyonun üstünde BEKLENEN input_reaches değeri yazıyor.
 * Açıklamalar fonksiyonların ÜSTÜNDE; gövdenin içi modele aynen gider.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* 1) Girdi VAR ama ULAŞMIYOR: main bu fonksiyonu sabit metinle çağırıyor.
 *    "sabit" 6 byte, buf 16 byte: taşma yok.
 *    BEKLENEN: input_reaches = false */
static void show_label(const char *label)
{
    char buf[16];
    strcpy(buf, label); // SAFE
    printf("%s\n", buf);
}

/* 2) Aynı fonksiyonda iki bulgu: a sabitten, b kullanıcıdan geliyor.
 *    BEKLENEN: satır (strcpy x, a) -> false ; satır (strcpy y, b) -> true */
static void copy_two(const char *a, const char *b)
{
    char x[16];
    char y[16];
    strcpy(x, a); // SAFE
    strcpy(y, b); // VULN CWE-120
    printf("%s %s\n", x, y);
}

/* 3) snprintf ile kopyalanıp system'e gidiyor (argv'den).
 *    BEKLENEN: input_reaches = true, yol: argv -> file -> cmd */
static void list_file(const char *file)
{
    char cmd[128];
    snprintf(cmd, sizeof(cmd), "ls -l %s", file);
    system(cmd); // VULN CWE-78
}

/* 4) getenv kaynağı: ortam değişkeni sprintf ile 32 byte'a yazılıyor.
 *    BEKLENEN: input_reaches = true, kaynak getenv */
static void greet(const char *name)
{
    char msg[32];
    sprintf(msg, "Merhaba %s", name); // VULN CWE-120
    puts(msg);
}

/* 5) Girdi fonksiyonun KENDİSİNDE (depth 0) ama bulguya ulaşmıyor:
 *    fgets ile okunan satır kullanılmıyor, printf'e sabit format değişkeni gidiyor.
 *    BEKLENEN: input_reaches = false */
static void read_and_print(void)
{
    char tmp[64];
    const char *fmt = "tamam\n";
    if (fgets(tmp, sizeof(tmp), stdin) == NULL)
        return;
    printf(fmt); // SAFE
}

/* 6) Girdi fonksiyonun kendisinde ve ulaşıyor: strtok ile parçalanıp printf'e format olarak gidiyor.
 *    BEKLENEN: input_reaches = true, yol: fgets -> raw -> tok */
static void read_and_echo(void)
{
    char raw[64];
    if (fgets(raw, sizeof(raw), stdin) == NULL)
        return;
    char *tok = strtok(raw, " ");
    if (tok != NULL)
        printf(tok); // VULN CWE-134
}

int main(int argc, char **argv)
{
    char line[256];
    if (fgets(line, sizeof(line), stdin) == NULL)
        return 1;
    line[strcspn(line, "\n")] = '\0';

    show_label("sabit");
    copy_two("sabit", line);
    if (argc > 1)
        list_file(argv[1]);
    char *home = getenv("HOME");
    if (home != NULL)
        greet(home);
    read_and_print();
    read_and_echo();
    return 0;
}
