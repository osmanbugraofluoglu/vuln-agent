/*
 * call_chain testi: girdi dışarıdan (fgets / argv) main'de alınır ve birkaç
 * fonksiyondan geçerek açığa ulaşır.
 * Satır sonundaki etiketler: VULN (+ beklenen CWE) / SAFE.
 * Açıklamalar fonksiyonların ÜSTÜNDE; gövdenin içi modele aynen gider.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int prices[8] = {5, 10, 15, 20, 25, 30, 35, 40};

/* Zincir 1 (3 fonksiyon): main (fgets) -> handle_request -> parse_name -> store_name
 * İstek "NAME:<isim>" biçiminde; isim uzunluğu kontrol edilmeden 16 byte'a kopyalanır. */
static void store_name(const char *name)
{
    char buf[16];
    strcpy(buf, name); // VULN CWE-120
    printf("isim: %s\n", buf);
}

static void parse_name(const char *line)
{
    const char *p = strchr(line, ':');
    store_name(p ? p + 1 : line);
}

static void handle_request(const char *req)
{
    if (strncmp(req, "NAME", 4) == 0)
        parse_name(req + 4);
}

/* Zincir 2 (3 fonksiyon): main (atoi(argv[1])) -> run_query -> pick_item -> get_price
 * Komut satırından gelen sayı kontrol edilmeden dizi indeksi olur. */
static int get_price(int idx)
{
    return prices[idx]; // VULN CWE-129
}

static int pick_item(int id)
{
    return get_price(id - 1);
}

static int run_query(int id)
{
    return pick_item(id) * 2;
}

/* Aynı zincir, ama indeks iki yönlü kontrol ediliyor: güvenli. */
static int get_price_checked(int idx)
{
    if (idx < 0 || idx >= 8)
        return -1;
    return prices[idx]; // SAFE
}

static int pick_item_checked(int id)
{
    return get_price_checked(id - 1);
}

static int run_query_checked(int id)
{
    return pick_item_checked(id) * 2;
}

/* Zincir 3 (5 fonksiyon): main -> deep1 -> deep2 -> deep3 -> deep4 -> deep5
 * Açık gerçek, ama girdi 5 seviye yukarıda: 4 seviye sınırı yüzünden
 * call_chain BOŞ kalmalı (sınırın kendisini test eder). */
static void deep5(const char *s)
{
    char b[8];
    strcpy(b, s); // VULN CWE-120
    puts(b);
}

static void deep4(const char *s)
{
    deep5(s);
}

static void deep3(const char *s)
{
    deep4(s);
}

static void deep2(const char *s)
{
    deep3(s);
}

static void deep1(const char *s)
{
    deep2(s);
}

/* Özyineleme: echo_loop kendini çağırır. Zincir takibi döngüye girmemeli;
 * main -> echo_loop (1 seviye) bulunmalı. */
static void echo_loop(const char *s, int n)
{
    char b[8];
    if (n <= 0)
        return;
    strcpy(b, s); // VULN CWE-120
    puts(b);
    echo_loop(s, n - 1);
}

int main(int argc, char **argv)
{
    char line[256];
    if (fgets(line, sizeof(line), stdin) == NULL)
        return 1;
    line[strcspn(line, "\n")] = '\0';
    handle_request(line);

    if (argc > 1) {
        int id = atoi(argv[1]);
        printf("%d %d\n", run_query(id), run_query_checked(id));
    }
    deep1(line);
    echo_loop(line, 2);
    return 0;
}
