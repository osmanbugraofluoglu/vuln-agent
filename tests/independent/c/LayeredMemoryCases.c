#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    char name[16];
    char email[32];
    void (*audit)(const char *);
} user_t;

// Audit callback stored inside the heap object.
static void audit_log(const char *msg)
{
    printf("audit: %s\n", msg);
}

// Copies the value of key from a query string into out, truncating to fit.
static int get_param(const char *query, const char *key, char *out, size_t out_size)
{
    size_t key_len = strlen(key);
    const char *p = query;
    while (p != NULL && *p != '\0') {
        if (strncmp(p, key, key_len) == 0 && p[key_len] == '=') {
            const char *v = p + key_len + 1;
            size_t n = strcspn(v, "&");
            if (n >= out_size) {
                n = out_size - 1;
            }
            memcpy(out, v, n); // SAFE
            out[n] = '\0';
            return 1;
        }
        p = strchr(p, '&');
        if (p != NULL) {
            p++;
        }
    }
    return 0;
}

// Skips leading spaces without changing the length of the remaining text.
static const char *skip_spaces(const char *s)
{
    while (*s == ' ') {
        s++;
    }
    return s;
}

// Repository sink: the heap object has a 16-byte name field followed by email and a function pointer.
static int repo_store_vuln(const char *name, const char *email)
{
    user_t *u = malloc(sizeof(user_t));
    if (u == NULL) {
        return -1;
    }
    u->audit = audit_log;
    snprintf(u->email, sizeof(u->email), "%s", email);
    strcpy(u->name, name); // VULN CWE-122
    u->audit("user stored");
    free(u);
    return 0;
}

// Service layer: normalizes the name pointer and forwards both values.
static int service_register_vuln(const char *name, const char *email)
{
    const char *clean_name = skip_spaces(name);
    return repo_store_vuln(clean_name, email);
}

// Controller layer: extracts query parameters into 256-byte buffers and calls the service (vulnerable chain: controller -> service -> repository).
int controller_register_vuln(const char *query_string)
{
    char name[256];
    char email[256];
    if (!get_param(query_string, "name", name, sizeof(name))) {
        return -1;
    }
    if (!get_param(query_string, "email", email, sizeof(email))) {
        return -1;
    }
    return service_register_vuln(name, email);
}

// Safe repository twin: the name is written with a bounded snprintf.
static int repo_store_safe(const char *name, const char *email)
{
    user_t *u = malloc(sizeof(user_t));
    if (u == NULL) {
        return -1;
    }
    u->audit = audit_log;
    snprintf(u->email, sizeof(u->email), "%s", email);
    snprintf(u->name, sizeof(u->name), "%s", name); // SAFE
    u->audit("user stored");
    free(u);
    return 0;
}

// Safe service twin.
static int service_register_safe(const char *name, const char *email)
{
    const char *clean_name = skip_spaces(name);
    return repo_store_safe(clean_name, email);
}

// Safe controller twin.
int controller_register_safe(const char *query_string)
{
    char name[256];
    char email[256];
    if (!get_param(query_string, "name", name, sizeof(name))) {
        return -1;
    }
    if (!get_param(query_string, "email", email, sizeof(email))) {
        return -1;
    }
    return service_register_safe(name, email);
}

// Repository sink: the search term is formatted into a 64-byte stack buffer with sprintf.
static int repo_find_vuln(const char *term)
{
    char pattern[64];
    sprintf(pattern, "%%%s%%", term); // VULN CWE-121
    printf("pattern=%s\n", pattern);
    return 0;
}

// Service layer for the search chain.
static int service_search_vuln(const char *term)
{
    return repo_find_vuln(skip_spaces(term));
}

// Controller for the search chain (controller -> service -> repository).
int controller_search_vuln(const char *query_string)
{
    char term[256];
    if (!get_param(query_string, "q", term, sizeof(term))) {
        return -1;
    }
    return service_search_vuln(term);
}

// Safe repository twin: snprintf with sizeof.
static int repo_find_safe(const char *term)
{
    char pattern[64];
    snprintf(pattern, sizeof(pattern), "%%%s%%", term); // SAFE
    printf("pattern=%s\n", pattern);
    return 0;
}

// Safe service twin.
static int service_search_safe(const char *term)
{
    return repo_find_safe(skip_spaces(term));
}

// Safe controller twin.
int controller_search_safe(const char *query_string)
{
    char term[256];
    if (!get_param(query_string, "q", term, sizeof(term))) {
        return -1;
    }
    return service_search_safe(term);
}

// Repository sink with a signed length: negative values pass the upper-bound check and become huge in memcpy.
static int repo_write_blob_vuln(const char *data, int len)
{
    char blob[128];
    if (len > (int)sizeof(blob)) {
        return -1;
    }
    memcpy(blob, data, len); // VULN CWE-787
    return blob[0];
}

// Service layer for the upload chain, forwards the signed length unchanged.
static int service_upload_vuln(const char *data, int len)
{
    return repo_write_blob_vuln(data, len);
}

// Controller for the upload chain: atoi produces a signed length from the query string.
int controller_upload_vuln(const char *query_string)
{
    char data[256];
    char len_text[16];
    if (!get_param(query_string, "data", data, sizeof(data))) {
        return -1;
    }
    if (!get_param(query_string, "len", len_text, sizeof(len_text))) {
        return -1;
    }
    return service_upload_vuln(data, atoi(len_text));
}

// Safe repository twin: unsigned length with a full range check.
static int repo_write_blob_safe(const char *data, size_t len)
{
    char blob[128];
    if (len > sizeof(blob)) {
        return -1;
    }
    memcpy(blob, data, len); // SAFE
    return blob[0];
}

// Safe service twin.
static int service_upload_safe(const char *data, size_t len)
{
    return repo_write_blob_safe(data, len);
}

// Safe controller twin: strtoul gives an unsigned length and is capped by the source buffer size.
int controller_upload_safe(const char *query_string)
{
    char data[256];
    char len_text[16];
    if (!get_param(query_string, "data", data, sizeof(data))) {
        return -1;
    }
    if (!get_param(query_string, "len", len_text, sizeof(len_text))) {
        return -1;
    }
    size_t len = strtoul(len_text, NULL, 10);
    if (len > sizeof(data)) {
        return -1;
    }
    return service_upload_safe(data, len);
}
