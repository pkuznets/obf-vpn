#pragma once

#include <stdint.h>

/*
 * Open a TUN interface, assign IPs and MTU.
 *
 * Linux  : creates /dev/net/tun → tries tun0..tun9
 * macOS  : creates utun via SYSPROTO_CONTROL (first free utunN)
 *
 * ifname_out — filled with the actual interface name (e.g. "tun0", "utun2").
 *              Must point to a buffer of at least 16 bytes.
 *
 * tun_cidr_prefix: 0 = point-to-point (peer_ip is remote tunnel address).
 *                  >0 = on-link subnet (e.g. 24 for 10.8.0.1/24) for multi-client.
 *
 * Returns the file descriptor on success, -1 on failure.
 */
int tun_open(const char *local_ip, const char *peer_ip, int mtu,
             char *ifname_out, int tun_cidr_prefix);

/*
 * Read one IP packet from TUN. Returns byte count or -1 on error.
 */
int tun_read(int fd, uint8_t *buf, int maxlen);

/*
 * Write one IP packet to TUN. Returns byte count or -1 on error.
 */
int tun_write(int fd, const uint8_t *buf, int len);
