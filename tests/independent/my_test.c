#include <stdio.h>
#include <string.h>

// This function takes a password as input.
void check_password(char *input) {
    char actual_password[10];
    
    // Input is copied into a 10-character buffer without length check (Buffer Overflow)
    strcpy(actual_password, input); // VULN CWE-120
    
    printf("Password copied.\n");
}

// This function takes an index number as input.
int get_price(int index) {
    int prices[5] = {10, 20, 30, 40, 50};
    
    // Array element is read without checking the index bounds (Out-of-bounds Read)
    return prices[index]; // VULN CWE-129
}

// This is a safe function, the index is checked.
int get_safe_price(int index) {
    int prices[5] = {10, 20, 30, 40, 50};
    
    if (index < 0 || index >= 5) {
        return -1; 
    }
    
    // This line is safe because the index bounds were checked above.
    return prices[index]; // SAFE
}