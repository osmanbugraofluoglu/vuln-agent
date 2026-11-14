#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NAME_MAX_LEN 32
#define PATH_MAX_LEN 64

typedef struct {
    char token[16];
    void (*on_close)(void);
} session_t;

// Stack overflow: attacker text copied with strcpy into a 32-byte buffer.
void greet_unbounded(const char *name)
{
    char buf[NAME_MAX_LEN];
    strcpy(buf, name); // VULN CWE-121
    printf("Hello %s\n", buf);
}

// Safe twin: bounded copy with explicit termination.
void greet_bounded(const char *name)
{
    char buf[NAME_MAX_LEN];
    strncpy(buf, name, sizeof(buf) - 1); // SAFE
    buf[sizeof(buf) - 1] = '\0';
    printf("Hello %s\n", buf);
}

// Stack overflow: attacker file name appended to a constant prefix with strcat.
void build_path_unbounded(const char *file)
{
    char path[PATH_MAX_LEN];
    strcpy(path, "/var/data/");
    strcat(path, file); // VULN CWE-121
    puts(path);
}

// Safe twin: snprintf truncates to the destination size.
void build_path_bounded(const char *file)
{
    char path[PATH_MAX_LEN];
    snprintf(path, sizeof(path), "/var/data/%s", file); // SAFE
    puts(path);
}

// Stack overflow: two attacker strings formatted into a fixed buffer with sprintf.
void format_header_unbounded(const char *user, const char *role)
{
    char line[48];
    sprintf(line, "user=%s;role=%s", user, role); // VULN CWE-121
    puts(line);
}

// Safe twin: snprintf with sizeof.
void format_header_bounded(const char *user, const char *role)
{
    char line[48];
    snprintf(line, sizeof(line), "user=%s;role=%s", user, role); // SAFE
    puts(line);
}

// Stack overflow: environment value copied without a length check.
void load_home_unbounded(void)
{
    char buf[NAME_MAX_LEN];
    const char *home = getenv("HOME");
    if (home == NULL) {
        return;
    }
    strcpy(buf, home); // VULN CWE-121
    puts(buf);
}

// Safe twin: bounded copy of the environment value.
void load_home_bounded(void)
{
    char buf[NAME_MAX_LEN];
    const char *home = getenv("HOME");
    if (home == NULL) {
        return;
    }
    snprintf(buf, sizeof(buf), "%s", home); // SAFE
    puts(buf);
}

// Stack overflow: a bounded fgets into a large buffer is then copied into a small one.
void read_line_unbounded(void)
{
    char line[256];
    char small[NAME_MAX_LEN];
    if (fgets(line, sizeof(line), stdin) == NULL) {
        return;
    }
    strcpy(small, line); // VULN CWE-121
    puts(small);
}

// Safe twin: the second copy is bounded as well.
void read_line_bounded(void)
{
    char line[256];
    char small[NAME_MAX_LEN];
    if (fgets(line, sizeof(line), stdin) == NULL) {
        return;
    }
    snprintf(small, sizeof(small), "%s", line); // SAFE
    puts(small);
}

// Deceptive length check: len is a signed int, so a negative value passes the upper-bound test and becomes a huge size_t in memcpy.
int copy_signed_length(const char *data, const char *len_text)
{
    char blob[128];
    int len = atoi(len_text);
    if (len > (int)sizeof(blob)) {
        return -1;
    }
    memcpy(blob, data, len); // VULN CWE-787
    return blob[0];
}

// Safe twin: unsigned parse, full range check, no negative values.
int copy_unsigned_length(const char *data, const char *len_text)
{
    char blob[128];
    size_t len = strtoul(len_text, NULL, 10);
    if (len > sizeof(blob)) {
        return -1;
    }
    memcpy(blob, data, len); // SAFE
    return blob[0];
}

// Off-by-one: the loop writes one byte past the end of the buffer.
void copy_off_by_one(const char *src)
{
    char buf[NAME_MAX_LEN];
    for (size_t i = 0; i <= sizeof(buf); i++) {
        buf[i] = src[i]; // VULN CWE-787
    }
    buf[0] = buf[0];
}

// Safe twin: strict upper bound, stops at the terminator, always terminates.
void copy_bounded_loop(const char *src)
{
    char buf[NAME_MAX_LEN];
    size_t i = 0;
    for (; i < sizeof(buf) - 1 && src[i] != '\0'; i++) {
        buf[i] = src[i]; // SAFE
    }
    buf[i] = '\0';
    puts(buf);
}

// Heap overflow: the allocation forgets the terminating NUL byte.
char *duplicate_unbounded(const char *s)
{
    char *p = malloc(strlen(s));
    if (p == NULL) {
        return NULL;
    }
    strcpy(p, s); // VULN CWE-122
    return p;
}

// Safe twin: allocation includes the terminator.
char *duplicate_bounded(const char *s)
{
    char *p = malloc(strlen(s) + 1);
    if (p == NULL) {
        return NULL;
    }
    strcpy(p, s); // SAFE
    return p;
}

// Heap overflow through a 32-bit multiplication overflow: a large count wraps total to a tiny allocation.
uint8_t *pack_records_unchecked(const uint8_t *src, uint32_t count)
{
    uint32_t total = count * 16u;
    uint8_t *buf = malloc(total);
    if (buf == NULL) {
        return NULL;
    }
    for (uint32_t i = 0; i < count; i++) {
        memcpy(buf + (size_t)i * 16, src + (size_t)i * 16, 16); // VULN CWE-122
    }
    return buf;
}

// Safe twin: the multiplication is checked against SIZE_MAX before allocation.
uint8_t *pack_records_checked(const uint8_t *src, uint32_t count)
{
    if (count == 0 || count > SIZE_MAX / 16) {
        return NULL;
    }
    size_t total = (size_t)count * 16;
    uint8_t *buf = malloc(total);
    if (buf == NULL) {
        return NULL;
    }
    for (uint32_t i = 0; i < count; i++) {
        memcpy(buf + (size_t)i * 16, src + (size_t)i * 16, 16); // SAFE
    }
    return buf;
}

// Overflowing token can overwrite the adjacent on_close function pointer.
void set_token_unbounded(session_t *s, const char *tok)
{
    strcpy(s->token, tok); // VULN CWE-120
}

// Safe twin: bounded write into the struct field.
void set_token_bounded(session_t *s, const char *tok)
{
    snprintf(s->token, sizeof(s->token), "%s", tok); // SAFE
}
