#include "log.h"

#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <time.h>

static const char *g_role = "?";

void obf_log_init(int is_server)
{
    g_role = is_server ? "server" : "client";
}

static void print_prefix(FILE *f)
{
    time_t t = time(NULL);
    struct tm tm;
    memset(&tm, 0, sizeof(tm));
    localtime_r(&t, &tm);
    char ts[32];
    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", &tm);
    fprintf(f, "[%s] [%s] ", ts, g_role);
}

void obf_log_info(const char *fmt, ...)
{
    print_prefix(stderr);
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    fflush(stderr);
}

void obf_log_warn(const char *fmt, ...)
{
    print_prefix(stderr);
    fputs("WARN: ", stderr);
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    fflush(stderr);
}
