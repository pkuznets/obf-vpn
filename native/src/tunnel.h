#pragma once

#include "profile.h"

typedef struct {
    const profile_t *profile;
    int              is_server; /* 1 = server, 0 = client (from profile.mode) */
} tunnel_cfg_t;

/*
 * Open TUN, bind/connect UDP, run the main packet forwarding loop.
 * Blocks until error. Returns -1 on fatal error.
 */
int tunnel_run(const tunnel_cfg_t *cfg);
