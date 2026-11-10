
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


// Multi-hop input propagation to an unsafe stack copy.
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


// Direct unsafe formatted output into a fixed-size stack buffer.
void vulnerableFormat(const char *username) {
    char greeting[40];
    sprintf(greeting, "Welcome, %s", username); // VULN CWE-121
    printf("%s\n", greeting);
}


// Unchecked length is propagated through multiple functions.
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


// Input is copied into a global buffer without checking its capacity.
void vulnerableGlobalCopy(const char *input, size_t length) {
    memcpy(globalBuffer, input, length); // VULN CWE-787
}


// Safe counterpart: bounded copying and explicit termination.
void safeCopyRepository(const char *data) {
    char localBuffer[32];
    size_t length = strnlen(data, sizeof(localBuffer) - 1);
    memcpy(localBuffer, data, length);
    localBuffer[length] = '\0'; // SAFE
    printf("%s\n", localBuffer);
}

void safeCopyService(const char *data) {
    safeCopyRepository(data);
}

void safeCopyController(const char *data) {
    safeCopyService(data);
}


// Safe counterpart: snprintf limits the output size.
void safeFormat(const char *username) {
    char greeting[40];
    snprintf(greeting, sizeof(greeting), "Welcome, %s", username); // SAFE
    printf("%s\n", greeting);
}


// Safe counterpart: the requested copy length is validated.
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


// Safe counterpart: global buffer capacity is checked.
void safeGlobalCopy(const char *input, size_t length) {
    if (input == NULL || length >= sizeof(globalBuffer))
        return;

    memcpy(globalBuffer, input, length); // SAFE
    globalBuffer[length] = '\0';
}


// Input reader used by the local test harness.
void readInput(char *buffer, size_t capacity) {
    if (fgets(buffer, (int)capacity, stdin) == NULL)
        buffer[0] = '\0';

    buffer[strcspn(buffer, "\n")] = '\0';
}


// Local test entry point.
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
