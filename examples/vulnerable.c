/*
 * UYARI: Bu dosya BİLEREK güvenlik açıkları içerir.
 * Sadece statik analiz aracını test etmek içindir.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* 1) Buffer overflow: 10 byte'lık diziye 11. elemana yazılıyor */
void off_by_one(void)
{
    char buf[10];
    for (int i = 0; i <= 10; i++) {
        buf[i] = 'A';
    }
    printf("%c\n", buf[0]);
}

/* 2) Bellek sızıntısı: malloc ile alınan bellek free edilmiyor */
void memory_leak(void)
{
    char *p = malloc(100);
    if (p == NULL)
        return;
    strcpy(p, "merhaba");
}

/* 3) Use-after-free: serbest bırakılan bellek tekrar kullanılıyor */
void use_after_free(void)
{
    char *p = malloc(16);
    if (p == NULL)
        return;
    free(p);
    p[0] = 'X';
}

/* 4) Double free: aynı bellek iki kez serbest bırakılıyor */
void double_free(void)
{
    char *p = malloc(16);
    free(p);
    free(p);
}

/* 5) Null pointer dereference */
void null_deref(void)
{
    int *p = NULL;
    *p = 5;
}

/* 6) Sabit boyutlu diziye uzun string kopyalama */
void copy_overflow(void)
{
    char small[8];
    strcpy(small, "bu metin cok uzun");
    printf("%s\n", small);
}

/* 7) Başlatılmamış değişken kullanımı */
int uninit(void)
{
    int x;
    return x + 1;
}

int main(void)
{
    off_by_one();
    memory_leak();
    use_after_free();
    double_free();
    null_deref();
    copy_overflow();
    return uninit();
}
