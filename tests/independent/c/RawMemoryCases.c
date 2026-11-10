#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// ==========================================
// 1. REPOSITORY LAYER (Sinks)
// ==========================================

// Saves data to a fixed-size buffer causing an overflow
void repo_save_data(const char *input) {
    char buffer[64];
    strcpy(buffer, input); // VULN CWE-120
}

// Safely copies data using string bounded functions
void repo_save_data_safe(const char *input) {
    char buffer[64];
    strncpy(buffer, input, sizeof(buffer) - 1);
    buffer[sizeof(buffer) - 1] = '\0'; // SAFE
}

// Formats a string unsafely into a small buffer
void repo_format_log(const char *msg) {
    char log_buffer[128];
    sprintf(log_buffer, "Log entry: %s", msg); // VULN CWE-120
}

// Safely formats string using snprintf
void repo_format_log_safe(const char *msg) {
    char log_buffer[128];
    snprintf(log_buffer, sizeof(log_buffer), "Log entry: %s", msg); // SAFE
}

// Insufficiently checks size before copying causing logical trap
void repo_save_insufficient(const char *input) {
    char buffer[32];
    size_t len = strlen(input);
    if (len != 256) {
        strcpy(buffer, input); // VULN CWE-120
    }
}


// ==========================================
// 2. SERVICE LAYER (Multi-hop routing)
// ==========================================

// Processes payload and forwards to repository
void service_process_payload(const char *payload) {
    repo_save_data(payload);
}

// Processes payload and safely forwards to repository
void service_process_payload_safe(const char *payload) {
    repo_save_data_safe(payload);
}

// Forwards message for logging
void service_log_event(const char *message) {
    repo_format_log(message);
}

// Safely forwards message for logging
void service_log_event_safe(const char *message) {
    repo_format_log_safe(message);
}

// Processes payload with insufficient checks
void service_process_insufficient(const char *payload) {
    repo_save_insufficient(payload);
}


// ==========================================
// 3. CONTROLLER LAYER (Endpoints & Direct Flows)
// ==========================================

// Handles incoming request directly causing buffer overflow (Direct Flow)
void controller_direct_handler(int argc, char **argv) {
    if (argc > 1) {
        char local_buf[16];
        strcpy(local_buf, argv[1]); // VULN CWE-120
    }
}

// Safely handles incoming request directly (Direct Flow)
void controller_direct_handler_safe(int argc, char **argv) {
    if (argc > 1) {
        char local_buf[16];
        strncpy(local_buf, argv[1], sizeof(local_buf) - 1);
        local_buf[sizeof(local_buf) - 1] = '\0'; // SAFE
    }
}

// Routes request payload to service layer (Multi-hop)
void controller_route_payload(char *req_payload) {
    service_process_payload(req_payload);
}

// Routes request payload safely to service layer (Multi-hop)
void controller_route_payload_safe(char *req_payload) {
    service_process_payload_safe(req_payload);
}

// Routes event data to service layer (Multi-hop)
void controller_route_event(char *req_event) {
    service_log_event(req_event);
}

// Routes event data safely to service layer (Multi-hop)
void controller_route_event_safe(char *req_event) {
    service_log_event_safe(req_event);
}

// Routes request payload with insufficient safety trap (Multi-hop)
void controller_route_insufficient(char *req_payload) {
    service_process_insufficient(req_payload);
}
