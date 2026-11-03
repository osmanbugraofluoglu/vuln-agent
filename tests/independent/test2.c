#include <stdio.h>
#include <stdlib.h>

// Bu fonksiyon dışarıdan gelen metni doğrudan ekrana basar (Format String Açığı)
void print_message(char *user_input) {
    // Güvenlik açığı: Girdi doğrudan printf'e veriliyor
    printf(user_input); // VULN CWE-134
}

// Bu fonksiyon güvenlidir
void print_safe_message(char *user_input) {
    // Güvenli kullanım: %s formatı ile kullanılıyor
    printf("%s", user_input); // SAFE
}

// Bu fonksiyon silinmiş bir belleği tekrar kullanmaya çalışır (Use-After-Free)
void process_data() {
    char *data = (char *)malloc(20);
    free(data); // Bellek silindi
    
    // Güvenlik açığı: Silinmiş bellek tekrar kullanılmaya çalışılıyor
    data[0] = 'A'; // VULN CWE-416
}