#include <stdio.h>
#include <string.h>

void check_password(char *input) {
    char actual_password[10];
    

    strcpy(actual_password, input); // VULN CWE-120
    
    printf("Password copied.\n");
}

int get_price(int index) {
    int prices[5] = {10, 20, 30, 40, 50};
    

    return prices[index]; // VULN CWE-129
}

int get_safe_price(int index) {
    int prices[5] = {10, 20, 30, 40, 50};
    
    if (index < 0 || index >= 5) {
        return -1; 
    }
    
    return prices[index]; // SAFE
}