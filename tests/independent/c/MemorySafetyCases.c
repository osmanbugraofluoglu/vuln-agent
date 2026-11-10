#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define INPUT_LIMIT 4096

typedef struct {
    char username[32];
    char department[32];
} UserRecord;

typedef struct {
    char header[16];
    char payload[64];
} Packet;

static char globalBuffer[128];

void vulnerableCopyRepository(const char *data) {
    char localBuffer[32];
    strcpy(localBuffer, data); // VULN CWE-121
    printf("%s\n", localBuffer);
}

void vulnerableCopyService(const char *data) {
    vulnerableCopyRepository(data);
}

void vulnerableCopyController(const char *data) {
    vulnerableCopyService(data);
}

void vulnerableFormat(const char *username) {
    char greeting[40];
    sprintf(greeting, "Welcome, %s", username); // VULN CWE-121
    printf("%s\n", greeting);
}

void vulnerablePacketRepository(const char *input, size_t length) {
    Packet packet;
    memcpy(packet.payload, input, length); // VULN CWE-787
    printf("%s\n", packet.payload);
}

void vulnerablePacketService(const char *input, size_t length) {
    vulnerablePacketRepository(input, length);
}

void vulnerablePacketController(const char *input, size_t length) {
    vulnerablePacketService(input, length);
}

void vulnerableGlobalCopy(const char *input, size_t length) {
    memcpy(globalBuffer, input, length); // VULN CWE-787
}

void safeCopyRepository(const char *data) {
    char localBuffer[32];
    size_t length = strnlen(data, sizeof(localBuffer) - 1);
    memcpy(localBuffer, data, length); // SAFE
    localBuffer[length] = '\0';
    printf("%s\n", localBuffer);
}

void safeCopyService(const char *data) {
    safeCopyRepository(data);
}

void safeCopyController(const char *data) {
    safeCopyService(data);
}

void safeFormat(const char *username) {
    char greeting[40];
    snprintf(greeting, sizeof(greeting), "Welcome, %s", username); // SAFE
    printf("%s\n", greeting);
}

void safePacketRepository(const char *input, size_t length) {
    Packet packet = {0};

    if (input == NULL || length >= sizeof(packet.payload))
        return;

    memcpy(packet.payload, input, length); // SAFE
    packet.payload[length] = '\0';
    printf("%s\n", packet.payload);
}

void safePacketService(const char *input, size_t length) {
    safePacketRepository(input, length);
}

void safePacketController(const char *input, size_t length) {
    safePacketService(input, length);
}

void safeGlobalCopy(const char *input, size_t length) {
    if (input == NULL || length >= sizeof(globalBuffer))
        return;

    memcpy(globalBuffer, input, length); // SAFE
    globalBuffer[length] = '\0';
}

void readInput(char *buffer, size_t capacity) {
    if (fgets(buffer, (int)capacity, stdin) == NULL)
        buffer[0] = '\0';

    buffer[strcspn(buffer, "\n")] = '\0';
}

int main(void) {
    char input[INPUT_LIMIT];
    readInput(input, sizeof(input));

    vulnerableCopyController(input);
    vulnerableFormat(input);
    vulnerablePacketController(input, strlen(input));
    vulnerableGlobalCopy(input, strlen(input));

    safeCopyController(input);
    safeFormat(input);
    safePacketController(input, strlen(input));
    safeGlobalCopy(input, strlen(input));

    return 0;
}
