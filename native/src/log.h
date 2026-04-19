#pragma once

/*
 * Role-aware logging: call obf_log_init() once per process before other
 * obf_log_* calls. Timestamps are local wall clock; all lines go to stderr.
 */
void obf_log_init(int is_server);

void obf_log_info(const char *fmt, ...)
    __attribute__((format(printf, 1, 2)));
void obf_log_warn(const char *fmt, ...)
    __attribute__((format(printf, 1, 2)));
