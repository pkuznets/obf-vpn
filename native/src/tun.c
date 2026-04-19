#include "tun.h"
#include "log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>

/* ============================================================= Linux ====== */
#ifdef __linux__

#include <fcntl.h>
#include <sys/ioctl.h>
#include <linux/if.h>
#include <linux/if_tun.h>

int tun_open(const char *local_ip, const char *peer_ip, int mtu,
             char *ifname_out, int tun_cidr_prefix)
{
    int fd = open("/dev/net/tun", O_RDWR);
    if (fd < 0) {
        obf_log_warn("open /dev/net/tun: %s", strerror(errno));
        return -1;
    }

    struct ifreq ifr;
    int found = -1;
    for (int i = 0; i < 10 && found < 0; i++) {
        memset(&ifr, 0, sizeof(ifr));
        ifr.ifr_flags = IFF_TUN | IFF_NO_PI;   /* raw IP, no packet-info */
        snprintf(ifr.ifr_name, IFNAMSIZ, "tun%d", i);
        if (ioctl(fd, TUNSETIFF, &ifr) == 0) {
            snprintf(ifname_out, 16, "tun%d", i);
            found = i;
        }
    }
    if (found < 0) {
        obf_log_warn("TUNSETIFF: %s", strerror(errno));
        close(fd);
        return -1;
    }

    char cmd[256];

    if (tun_cidr_prefix > 0) {
        snprintf(cmd, sizeof(cmd),
                 "ip addr replace %s/%d dev %s 2>/dev/null || "
                 "ip addr add %s/%d dev %s 2>/dev/null || "
                 "ifconfig %s %s/%d up 2>/dev/null",
                 local_ip, tun_cidr_prefix, ifname_out, local_ip,
                 tun_cidr_prefix, ifname_out, ifname_out, local_ip,
                 tun_cidr_prefix);
    } else {
        /* Assign addresses — try iproute2 first, fall back to ifconfig */
        snprintf(cmd, sizeof(cmd),
                 "ip addr add %s peer %s dev %s 2>/dev/null || "
                 "ifconfig %s %s pointopoint %s up 2>/dev/null",
                 local_ip, peer_ip, ifname_out, ifname_out, local_ip, peer_ip);
    }
    if (system(cmd) != 0) {
        obf_log_warn("tun: failed to assign addresses on %s", ifname_out);
        close(fd);
        return -1;
    }

    snprintf(cmd, sizeof(cmd),
             "ip link set %s up mtu %d 2>/dev/null || "
             "ifconfig %s mtu %d up 2>/dev/null",
             ifname_out, mtu, ifname_out, mtu);
    if (system(cmd) != 0) { /* mtu — non-fatal */ }

    obf_log_info("tun: %s up  local=%s  peer=%s  mtu=%d",
                 ifname_out, local_ip, peer_ip, mtu);
    return fd;
}

int tun_read(int fd, uint8_t *buf, int maxlen)
{
    int n = (int)read(fd, buf, (size_t)maxlen);
    if (n < 0) {
        if (errno != EAGAIN && errno != EWOULDBLOCK)
            obf_log_warn("tun_read: %s", strerror(errno));
        return -1;
    }
    return n;
}

int tun_write(int fd, const uint8_t *buf, int len)
{
    int n = (int)write(fd, buf, (size_t)len);
    if (n < 0) {
        if (errno != EAGAIN && errno != EWOULDBLOCK)
            obf_log_warn("tun_write: %s", strerror(errno));
        return -1;
    }
    return n;
}

/* ============================================================= macOS ====== */
#elif defined(__APPLE__)

#include <sys/socket.h>
#include <sys/kern_control.h>
#include <sys/sys_domain.h>
#include <net/if_utun.h>
#include <sys/ioctl.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#define UTUN_CONTROL_NAME "com.apple.net.utun_control"

int tun_open(const char *local_ip, const char *peer_ip, int mtu,
             char *ifname_out, int tun_cidr_prefix)
{
    int fd = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
    if (fd < 0) {
        obf_log_warn("socket(PF_SYSTEM): %s", strerror(errno));
        return -1;
    }

    struct ctl_info ci;
    memset(&ci, 0, sizeof(ci));
    strlcpy(ci.ctl_name, UTUN_CONTROL_NAME, sizeof(ci.ctl_name));
    if (ioctl(fd, CTLIOCGINFO, &ci) < 0) {
        obf_log_warn("CTLIOCGINFO: %s", strerror(errno));
        close(fd);
        return -1;
    }

    struct sockaddr_ctl sc;
    memset(&sc, 0, sizeof(sc));
    sc.sc_len     = sizeof(sc);
    sc.sc_family  = AF_SYSTEM;
    sc.ss_sysaddr = AF_SYS_CONTROL;
    sc.sc_id      = ci.ctl_id;
    sc.sc_unit    = 0;   /* 0 = auto-select first free utunN */

    if (connect(fd, (struct sockaddr *)&sc, sizeof(sc)) < 0) {
        obf_log_warn("connect utun: %s", strerror(errno));
        if (errno == EPERM || errno == EACCES)
            obf_log_warn("hint: macOS needs root for utun — run: sudo obfvpn <profile.json>");
        close(fd);
        return -1;
    }

    /* Retrieve actual interface name assigned by the kernel */
    socklen_t ifname_len = 16;
    if (getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME,
                   ifname_out, &ifname_len) < 0) {
        obf_log_warn("UTUN_OPT_IFNAME: %s", strerror(errno));
        close(fd);
        return -1;
    }

    char cmd[256];

    if (tun_cidr_prefix > 0) {
        snprintf(cmd, sizeof(cmd), "ifconfig %s %s/%d up", ifname_out, local_ip,
                 tun_cidr_prefix);
    } else {
        /* ifconfig utunX local peer up  — also installs a host route to peer */
        snprintf(cmd, sizeof(cmd), "ifconfig %s %s %s up", ifname_out, local_ip,
                 peer_ip);
    }
    if (system(cmd) != 0) {
        obf_log_warn("tun: ifconfig failed");
        close(fd);
        return -1;
    }

    snprintf(cmd, sizeof(cmd), "ifconfig %s mtu %d", ifname_out, mtu);
    system(cmd);

    obf_log_info("tun: %s up  local=%s  peer=%s  mtu=%d",
                 ifname_out, local_ip, peer_ip, mtu);
    return fd;
}

/*
 * macOS utun prepends a 4-byte address-family word to every packet.
 * Strip it on read, add it on write.
 */
int tun_read(int fd, uint8_t *buf, int maxlen)
{
    uint8_t tmp[65536 + 4];
    int n = (int)read(fd, tmp, sizeof(tmp));
    if (n < 0) {
        if (errno != EAGAIN && errno != EWOULDBLOCK)
            obf_log_warn("tun_read: %s", strerror(errno));
        return -1;
    }
    if (n < 4)
        return -1;
    n -= 4;
    if (n > maxlen) n = maxlen;
    memcpy(buf, tmp + 4, (size_t)n);
    return n;
}

int tun_write(int fd, const uint8_t *buf, int len)
{
    uint8_t version = (len > 0) ? (buf[0] >> 4) : 4;
    uint32_t af = (version == 6) ? htonl(AF_INET6) : htonl(AF_INET);

    uint8_t tmp[65536 + 4];
    memcpy(tmp, &af, 4);
    memcpy(tmp + 4, buf, (size_t)len);

    int n = (int)write(fd, tmp, (size_t)(len + 4));
    if (n < 0) {
        if (errno != EAGAIN && errno != EWOULDBLOCK)
            obf_log_warn("tun_write: %s", strerror(errno));
        return -1;
    }
    return n - 4;
}

/* =========================================================== unsupported == */
#else
#error "Unsupported platform — only Linux and macOS are supported"
#endif
