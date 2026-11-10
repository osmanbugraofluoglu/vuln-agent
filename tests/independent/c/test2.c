#include <stdio.h>
#include <stdlib.h>

void print_message(char *user_input) {
    printf(user_input); // VULN CWE-134
}

void print_safe_message(char *user_input) {
    printf("%s", user_input); // SAFE
}

void process_data() {
    char *data = (char *)malloc(20);
    free(data);

    data[0] = 'A'; // VULN CWE-416
}