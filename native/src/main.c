#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "profile.h"
#include "tunnel.h"

static void usage(const char *prog)
{
    fprintf(stderr,
            "Usage:\n"
            "  Client (JSON profile):\n"
            "    %s [--profile] <file.json>\n"
            "    %s profile.json\n"
            "\n"
            "  Server (no profile file — only CLI):\n"
            "    %s --server --subnet <IPv4/prefix> [--listen <port>] [--fifo <path>]\n"
            "\n"
            "  --subnet   e.g. 10.8.0.0/24 → TUN server 10.8.0.1, client 10.8.0.2\n"
            "             (prefix 8..30; two usable hosts: network+1 and network+2)\n"
            "  --listen   UDP port (default 5555)\n"
            "  --fifo     optional control FIFO (same as profile control_fifo)\n"
            "\n"
            "  Wire shape: server JSON defaults to negotiate from each client HELLO.\n"
            "              Optional \"strict_client_wire_shape\": true + packet_size/pad_mode\n"
            "              → require HELLO to match JSON (legacy locked mode).\n"
            "\n"
            "  Server with JSON (optional, advanced):\n"
            "    %s server.json\n",
            prog, prog, prog, prog);
}

int main(int argc, char *argv[])
{
    const char *profile_path     = NULL;
    int         cli_server       = 0;
    const char *subnet         = NULL;
    const char *control_fifo_cli = NULL;
    long        listen_port      = 5555;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--server") == 0) {
            cli_server = 1;
        } else if (strcmp(argv[i], "--profile") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "error: --profile needs a path\n");
                usage(argv[0]);
                return 1;
            }
            profile_path = argv[++i];
        } else if (strcmp(argv[i], "--subnet") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "error: --subnet needs a.b.c.d/prefix\n");
                usage(argv[0]);
                return 1;
            }
            subnet = argv[++i];
        } else if (strcmp(argv[i], "--listen") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "error: --listen needs a port number\n");
                usage(argv[0]);
                return 1;
            }
            listen_port = strtol(argv[++i], NULL, 10);
            if (listen_port <= 0 || listen_port > 65535) {
                fprintf(stderr, "error: invalid --listen port\n");
                return 1;
            }
        } else if (strcmp(argv[i], "--fifo") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "error: --fifo needs a path\n");
                usage(argv[0]);
                return 1;
            }
            control_fifo_cli = argv[++i];
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "error: unknown option '%s'\n", argv[i]);
            usage(argv[0]);
            return 1;
        } else if (!profile_path) {
            profile_path = argv[i];
        } else {
            fprintf(stderr, "error: unexpected argument '%s'\n", argv[i]);
            usage(argv[0]);
            return 1;
        }
    }

    profile_t profile;

    if (cli_server && profile_path) {
        fprintf(stderr,
                "error: use either --server (CLI) or a profile JSON file, not both\n");
        usage(argv[0]);
        return 1;
    }

    if (cli_server) {
        if (!subnet) {
            fprintf(stderr, "error: --server requires --subnet <IPv4/prefix>\n");
            usage(argv[0]);
            return 1;
        }
        if (profile_init_server_cli(&profile, (uint16_t)listen_port, subnet,
                                    control_fifo_cli)
            < 0)
            return 1;
    } else if (!profile_path) {
        usage(argv[0]);
        return 1;
    } else if (profile_load(profile_path, &profile) < 0) {
        fprintf(stderr, "error: failed to load profile '%s'\n", profile_path);
        return 1;
    }

    int is_server = (strcmp(profile.mode, "server") == 0);

    if (!is_server && profile.server[0] == '\0') {
        fprintf(stderr,
                "error: client profile needs non-empty \"server\" (VPN host)\n");
        return 1;
    }

    tunnel_cfg_t cfg = {
        .profile   = &profile,
        .is_server = is_server,
    };

    return tunnel_run(&cfg) < 0 ? 1 : 0;
}
