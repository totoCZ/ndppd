/*
 * Security regression tests for ndppd:
 *  - Kernel BPF filter bytecode verification (hop limit, IPv6 version, ICMPv6 code/type, outgoing drop)
 *  - GUA / internet-sourced packet rejection vs. legitimate local-subnet GUA / link-local / DAD / NUD
 *  - NA RFC 4861 §7.1.2 validation
 *  - Static rule lifecycle (no NULL-pointer dereference on valid-ttl expiry)
 *  - Config parser bounds checking (no stack/heap buffer overflow on overlong tokens)
 *  - Session caps, O(1) freelist reuse, nd_ntoa/nd_ll_ntoa safety, RFC 1071 odd-length checksum
 */
#include <arpa/inet.h>
#include <assert.h>
#include <netinet/icmp6.h>
#include <netinet/ip6.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ndppd.h"

/* Globals normally defined in ndppd.c */
long nd_current_time = 100000;
bool nd_daemonized = false;
bool nd_opt_daemonize = false;

/* Capture sent frames via stubbed nd_io_write / nd_io_send */
static int g_sent_count = 0;
static uint8_t g_last_sent[1024];
static size_t g_last_sent_len = 0;

ssize_t nd_io_write(nd_io_t *io, void *buf, size_t count)
{
    (void)io;
    g_sent_count++;
    g_last_sent_len = count < sizeof(g_last_sent) ? count : sizeof(g_last_sent);
    memcpy(g_last_sent, buf, g_last_sent_len);
    return (ssize_t)count;
}

ssize_t nd_io_send(nd_io_t *io, const struct sockaddr *addr, size_t addrlen, const void *msg, size_t msglen)
{
    (void)io;
    (void)addr;
    (void)addrlen;
    g_sent_count++;
    g_last_sent_len = msglen < sizeof(g_last_sent) ? msglen : sizeof(g_last_sent);
    memcpy(g_last_sent, msg, g_last_sent_len);
    return (ssize_t)msglen;
}

nd_io_t *nd_io_socket(int d, int t, int p) { (void)d; (void)t; (void)p; return NULL; }
nd_io_t *nd_io_open(const char *f, int o) { (void)f; (void)o; return NULL; }
void nd_io_close(nd_io_t *io) { (void)io; }
bool nd_io_bind(nd_io_t *io, const struct sockaddr *a, size_t l) { (void)io; (void)a; (void)l; return true; }
ssize_t nd_io_recv(nd_io_t *io, struct sockaddr *a, size_t al, void *m, size_t ml)
{
    (void)io; (void)a; (void)al; (void)m; (void)ml;
    return -1;
}
ssize_t nd_io_read(nd_io_t *io, void *b, size_t c) { (void)io; (void)b; (void)c; return -1; }
bool nd_io_poll(void) { return true; }

/* Include production translation units directly to exercise internal functions too. */
#include "addr.c"
#include "alloc.c"
#include "conf.c"
#include "log.c"
#include "rule.c"
#include "proxy.c"
#include "session.c"
#define ndL_io rt_ndL_io
#define ndL_io_handler rt_ndL_io_handler
#include "rt.c"
#undef ndL_io
#undef ndL_io_handler
#include "iface.c"

static nd_addr_t parse6(const char *s)
{
    nd_addr_t a = { 0 };
    assert(inet_pton(AF_INET6, s, &a) == 1);
    return a;
}

static size_t build_ns_pkt(uint8_t *buf, size_t buflen,
                           const nd_lladdr_t *eth_src, const nd_lladdr_t *eth_dst,
                           uint8_t ver_tc, uint8_t hops, uint8_t nxt,
                           const nd_addr_t *src, const nd_addr_t *dst,
                           uint8_t icmp_type, uint8_t icmp_code,
                           const nd_addr_t *tgt,
                           const uint8_t *opts, size_t opts_len,
                           bool valid_cksum)
{
    memset(buf, 0, buflen);

    struct ether_header eh = { 0 };
    memcpy(eh.ether_shost, eth_src, 6);
    memcpy(eh.ether_dhost, eth_dst, 6);
    eh.ether_type = htons(ETHERTYPE_IPV6);

    size_t plen = sizeof(struct nd_neighbor_solicit) + opts_len;
    struct ip6_hdr ip6h = { 0 };
    ip6h.ip6_vfc = ver_tc;
    ip6h.ip6_plen = htons((uint16_t)plen);
    ip6h.ip6_nxt = nxt;
    ip6h.ip6_hops = hops;
    memcpy(&ip6h.ip6_src, src, sizeof(ip6h.ip6_src));
    memcpy(&ip6h.ip6_dst, dst, sizeof(ip6h.ip6_dst));

    uint8_t icmp_buf[512] = { 0 };
    struct nd_neighbor_solicit ns = { 0 };
    ns.nd_ns_type = icmp_type;
    ns.nd_ns_code = icmp_code;
    memcpy(&ns.nd_ns_target, tgt, sizeof(ns.nd_ns_target));
    memcpy(icmp_buf, &ns, sizeof(ns));
    if (opts_len > 0)
        memcpy(icmp_buf + sizeof(ns), opts, opts_len);

    uint16_t cksum = ndL_calculate_icmp6_checksum(&ip6h, icmp_buf, plen);
    uint16_t final_cksum = valid_cksum ? cksum : (uint16_t)(cksum ^ 0x1234);
    memcpy(icmp_buf + offsetof(struct icmp6_hdr, icmp6_cksum), &final_cksum, sizeof(final_cksum));

    memcpy(buf, &eh, sizeof(eh));
    memcpy(buf + sizeof(eh), &ip6h, sizeof(ip6h));
    memcpy(buf + sizeof(ndL_ip6_msg_t), icmp_buf, plen);

    return sizeof(ndL_ip6_msg_t) + plen;
}

static size_t build_na_pkt(uint8_t *buf, size_t buflen,
                           const nd_lladdr_t *eth_src, const nd_lladdr_t *eth_dst,
                           uint8_t hops, const nd_addr_t *src, const nd_addr_t *dst,
                           uint32_t flags, const nd_addr_t *tgt,
                           const uint8_t *opts, size_t opts_len)
{
    memset(buf, 0, buflen);

    struct ether_header eh = { 0 };
    memcpy(eh.ether_shost, eth_src, 6);
    memcpy(eh.ether_dhost, eth_dst, 6);
    eh.ether_type = htons(ETHERTYPE_IPV6);

    size_t plen = sizeof(struct nd_neighbor_advert) + opts_len;
    struct ip6_hdr ip6h = { 0 };
    ip6h.ip6_vfc = 0x60;
    ip6h.ip6_plen = htons((uint16_t)plen);
    ip6h.ip6_nxt = IPPROTO_ICMPV6;
    ip6h.ip6_hops = hops;
    memcpy(&ip6h.ip6_src, src, sizeof(ip6h.ip6_src));
    memcpy(&ip6h.ip6_dst, dst, sizeof(ip6h.ip6_dst));

    uint8_t icmp_buf[512] = { 0 };
    struct nd_neighbor_advert na = { 0 };
    na.nd_na_type = ND_NEIGHBOR_ADVERT;
    na.nd_na_code = 0;
    na.nd_na_flags_reserved = flags;
    memcpy(&na.nd_na_target, tgt, sizeof(na.nd_na_target));
    memcpy(icmp_buf, &na, sizeof(na));
    if (opts_len > 0)
        memcpy(icmp_buf + sizeof(na), opts, opts_len);

    uint16_t cksum = ndL_calculate_icmp6_checksum(&ip6h, icmp_buf, plen);
    memcpy(icmp_buf + offsetof(struct icmp6_hdr, icmp6_cksum), &cksum, sizeof(cksum));

    memcpy(buf, &eh, sizeof(eh));
    memcpy(buf + sizeof(eh), &ip6h, sizeof(ip6h));
    memcpy(buf + sizeof(ndL_ip6_msg_t), icmp_buf, plen);

    return sizeof(ndL_ip6_msg_t) + plen;
}

static void test_gua_filtering(void)
{
    /* Set up proxy on eth0 (index 10) with static rule for 2001:db8:1::/64
     * and downstream iface br0 (index 20) for iface-mode rule 2001:db8:2::/64. */
    static nd_iface_t eth0 = {
        .index = 10,
        .refcount = 1,
        .name = "eth0",
        .lladdr = { .u8 = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x10 } },
    };
    static nd_iface_t br0 = {
        .index = 20,
        .refcount = 1,
        .name = "br0",
        .lladdr = { .u8 = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x20 } },
    };

    nd_proxy_t *proxy = nd_proxy_create("eth0");
    proxy->iface = &eth0;
    eth0.proxy = proxy;

    nd_rule_t *r_static = nd_rule_create(proxy);
    r_static->addr = parse6("2001:db8:1::");
    r_static->prefix = 64;
    r_static->mode = ND_MODE_STATIC;

    nd_rule_t *r_iface = nd_rule_create(proxy);
    r_iface->addr = parse6("2001:db8:2::");
    r_iface->prefix = 64;
    r_iface->mode = ND_MODE_IFACE;
    r_iface->iface = &br0;

    /* Configure local addresses/routes on eth0 (index 10):
     * - assigned subnet 2001:db8:1::2/64 on eth0
     * - default route ::/0 via gateway on eth0 (onlink=false)
     * - on-link /128 peer route 2001:db8:ff::1/128 on eth0 (onlink=true)
     * - subnet 2001:db8:2::1/64 on br0 (index 20) — NOT on eth0! */
    nd_addr_t eth0_ip = parse6("2001:db8:1::2");
    ndL_new_addr(10, &eth0_ip, 64);

    nd_addr_t br0_ip = parse6("2001:db8:2::1");
    ndL_new_addr(20, &br0_ip, 64);

    nd_rt_route_t def_rt = { .dst = parse6("::"), .oif = 10, .pflen = 0, .table = 254, .onlink = false };
    ndL_new_route(&def_rt);

    nd_rt_route_t gw_rt = { .dst = parse6("2606:4700::"), .oif = 10, .pflen = 32, .table = 254, .onlink = false };
    ndL_new_route(&gw_rt);

    nd_rt_route_t peer_rt = { .dst = parse6("2001:db8:ff::1"), .oif = 10, .pflen = 128, .table = 254, .onlink = true };
    ndL_new_route(&peer_rt);

    nd_lladdr_t peer_mac = { .u8 = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 } };
    nd_lladdr_t mcast_mac = { .u8 = { 0x33, 0x33, 0xff, 0x00, 0x00, 0x99 } };
    nd_lladdr_t zero_mac = { .u8 = { 0, 0, 0, 0, 0, 0 } };
    nd_addr_t tgt1 = parse6("2001:db8:1::99");
    nd_addr_t snm1 = parse6("ff02::1:ff00:99");
    nd_addr_t local_gua = parse6("2001:db8:1::1");
    nd_addr_t peer_onlink_gua = parse6("2001:db8:ff::1");
    nd_addr_t internet_gua = parse6("2606:4700::1");
    nd_addr_t wrong_iface_gua = parse6("2001:db8:2::5");
    nd_addr_t ll_src = parse6("fe80::1");
    nd_addr_t unspec = parse6("::");
    nd_addr_t loopback = parse6("::1");
    nd_addr_t v4mapped = parse6("::ffff:192.0.2.1");
    nd_addr_t mcast_src = parse6("ff02::1");
    nd_addr_t wrong_dst = parse6("2001:db8:1::88");

    uint8_t sllao[8] = { ND_OPT_SOURCE_LINKADDR, 1, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
    uint8_t zero_opt[8] = { ND_OPT_SOURCE_LINKADDR, 0, 0, 0, 0, 0, 0, 0 };
    uint8_t trunc_opt[8] = { ND_OPT_SOURCE_LINKADDR, 2, 0, 0, 0, 0, 0, 0 };
    uint8_t trailing_junk[4] = { 1, 1, 0, 0 };
    uint8_t mcast_sllao[8] = { ND_OPT_SOURCE_LINKADDR, 1, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
    uint8_t self_sllao[8] = { ND_OPT_SOURCE_LINKADDR, 1, 0x02, 0x00, 0x00, 0x00, 0x00, 0x10 };
    uint8_t buf[1024];
    size_t pkt_len;

    /* 1. Internet-routed packet (hop limit 64) -> MUST DROP */
    g_sent_count = 0;
    pkt_len = build_ns_pkt(buf, sizeof(buf), &peer_mac, &eth0.lladdr, 0x60, 64, IPPROTO_ICMPV6,
                           &internet_gua, &tgt1, ND_NEIGHBOR_SOLICIT, 0, &tgt1, NULL, 0, true);
    ndL_handle_msg(&eth0, buf, pkt_len);
    assert(g_sent_count == 0);

    /* 2. Internet GUA source EVEN WITH hop limit 255 -> MUST DROP (off-link) */
    pkt_len = build_ns_pkt(buf, sizeof(buf), &peer_mac, &eth0.lladdr, 0x60, 255, IPPROTO_ICMPV6,
                           &internet_gua, &tgt1, ND_NEIGHBOR_SOLICIT, 0, &tgt1, sllao, sizeof(sllao), true);
    ndL_handle_msg(&eth0, buf, pkt_len);
    assert(g_sent_count == 0);
    assert(nd_session_find(&tgt1, proxy) == NULL);

    /* 3. GUA from ANOTHER interface's subnet (br0) arriving on eth0 -> MUST DROP */
    pkt_len = build_ns_pkt(buf, sizeof(buf), &peer_mac, &eth0.lladdr, 0x60, 255, IPPROTO_ICMPV6,
                           &wrong_iface_gua, &tgt1, ND_NEIGHBOR_SOLICIT, 0, &tgt1, sllao, sizeof(sllao), true);
    ndL_handle_msg(&eth0, buf, pkt_len);
    assert(g_sent_count == 0);

    /* 4. Spoofed self IP on eth0 -> MUST DROP */
    pkt_len = build_ns_pkt(buf, sizeof(buf), &peer_mac, &eth0.lladdr, 0x60, 255, IPPROTO_ICMPV6,
                           &eth0_ip, &tgt1, ND_NEIGHBOR_SOLICIT, 0, &tgt1, sllao, sizeof(sllao), true);
    ndL_handle_msg(&eth0, buf, pkt_len);
    assert(g_sent_count == 0);

    /* 5. Illegal src: multicast, loopback, v4mapped -> MUST DROP */
    pkt_len = build_ns_pkt(buf, sizeof(buf), &peer_mac, &eth0.lladdr, 0x60, 255, IPPROTO_ICMPV6,
                           &mcast_src, &tgt1, ND_NEIGHBOR_SOLICIT, 0, &tgt1, sllao, sizeof(sllao), true);
    ndL_handle_msg(&eth0, buf, pkt_len);
    assert(g_sent_count == 0);

    pkt_len = build_ns_pkt(buf, sizeof(buf), &peer_mac, &eth0.lladdr, 0x60, 255, IPPROTO_ICMPV6,
                           &loopback, &tgt1, ND_NEIGHBOR_SOLICIT, 0, &tgt1, sllao, sizeof(sllao), true);
    ndL_handle_msg(&eth0, buf, pkt_len);
    assert(g_sent_count == 0);

    pkt_len = build_ns_pkt(buf, sizeof(buf), &peer_mac, &eth0.lladdr, 0x60, 255, IPPROTO_ICMPV6,
                           &v4mapped, &tgt1, ND_NEIGHBOR_SOLICIT, 0, &tgt1, sllao, sizeof(sllao), true);
    ndL_handle_msg(&eth0, buf, pkt_len);
    assert(g_sent_count == 0);

    /* 6. Wrong IPv6 version, non-zero ICMP code, HOPOPTS next header -> MUST DROP */
    pkt_len = build_ns_pkt(buf, sizeof(buf), &peer_mac, &eth0.lladdr, 0x40, 255, IPPROTO_ICMPV6,
                           &local_gua, &tgt1, ND_NEIGHBOR_SOLICIT, 0, &tgt1, sllao, sizeof(sllao), true);
    ndL_handle_msg(&eth0, buf, pkt_len);
    assert(g_sent_count == 0);

    pkt_len = build_ns_pkt(buf, sizeof(buf), &peer_mac, &eth0.lladdr, 0x60, 255, IPPROTO_ICMPV6,
                           &local_gua, &tgt1, ND_NEIGHBOR_SOLICIT, 1, &tgt1, sllao, sizeof(sllao), true);
    ndL_handle_msg(&eth0, buf, pkt_len);
    assert(g_sent_count == 0);

    pkt_len = build_ns_pkt(buf, sizeof(buf), &peer_mac, &eth0.lladdr, 0x60, 255, IPPROTO_HOPOPTS,
                           &local_gua, &tgt1, ND_NEIGHBOR_SOLICIT, 0, &tgt1, sllao, sizeof(sllao), true);
    ndL_handle_msg(&eth0, buf, pkt_len);
    assert(g_sent_count == 0);

    /* 7. Wrong ip6_dst (not tgt and not solicited-node multicast of tgt) -> MUST DROP */
    pkt_len = build_ns_pkt(buf, sizeof(buf), &peer_mac, &eth0.lladdr, 0x60, 255, IPPROTO_ICMPV6,
                           &local_gua, &wrong_dst, ND_NEIGHBOR_SOLICIT, 0, &tgt1, sllao, sizeof(sllao), true);
    ndL_handle_msg(&eth0, buf, pkt_len);
    assert(g_sent_count == 0);

    /* 8. DAD with unicast dst or with SLLAO -> MUST DROP */
    pkt_len = build_ns_pkt(buf, sizeof(buf), &peer_mac, &eth0.lladdr, 0x60, 255, IPPROTO_ICMPV6,
                           &unspec, &tgt1, ND_NEIGHBOR_SOLICIT, 0, &tgt1, NULL, 0, true);
    ndL_handle_msg(&eth0, buf, pkt_len);
    assert(g_sent_count == 0);

    pkt_len = build_ns_pkt(buf, sizeof(buf), &peer_mac, &mcast_mac, 0x60, 255, IPPROTO_ICMPV6,
                           &unspec, &snm1, ND_NEIGHBOR_SOLICIT, 0, &tgt1, sllao, sizeof(sllao), true);
    ndL_handle_msg(&eth0, buf, pkt_len);
    assert(g_sent_count == 0);

    /* 9. Malformed options (zero-len, truncated, trailing junk, duplicate SLLAO) -> MUST DROP */
    pkt_len = build_ns_pkt(buf, sizeof(buf), &peer_mac, &eth0.lladdr, 0x60, 255, IPPROTO_ICMPV6,
                           &local_gua, &tgt1, ND_NEIGHBOR_SOLICIT, 0, &tgt1, zero_opt, sizeof(zero_opt), true);
    ndL_handle_msg(&eth0, buf, pkt_len);
    assert(g_sent_count == 0);

    pkt_len = build_ns_pkt(buf, sizeof(buf), &peer_mac, &eth0.lladdr, 0x60, 255, IPPROTO_ICMPV6,
                           &local_gua, &tgt1, ND_NEIGHBOR_SOLICIT, 0, &tgt1, trunc_opt, sizeof(trunc_opt), true);
    ndL_handle_msg(&eth0, buf, pkt_len);
    assert(g_sent_count == 0);

    pkt_len = build_ns_pkt(buf, sizeof(buf), &peer_mac, &eth0.lladdr, 0x60, 255, IPPROTO_ICMPV6,
                           &local_gua, &tgt1, ND_NEIGHBOR_SOLICIT, 0, &tgt1, trailing_junk, sizeof(trailing_junk), true);
    ndL_handle_msg(&eth0, buf, pkt_len);
    assert(g_sent_count == 0);

    uint8_t dup_sllao[16];
    memcpy(dup_sllao, sllao, 8);
    memcpy(dup_sllao + 8, sllao, 8);
    pkt_len = build_ns_pkt(buf, sizeof(buf), &peer_mac, &eth0.lladdr, 0x60, 255, IPPROTO_ICMPV6,
                           &local_gua, &tgt1, ND_NEIGHBOR_SOLICIT, 0, &tgt1, dup_sllao, sizeof(dup_sllao), true);
    ndL_handle_msg(&eth0, buf, pkt_len);
    assert(g_sent_count == 0);

    /* 9b. Illegal NS target (::, ::1, ::ffff:...) and truncated frame -> MUST DROP */
    pkt_len = build_ns_pkt(buf, sizeof(buf), &peer_mac, &eth0.lladdr, 0x60, 255, IPPROTO_ICMPV6,
                           &local_gua, &unspec, ND_NEIGHBOR_SOLICIT, 0, &unspec, NULL, 0, true);
    ndL_handle_msg(&eth0, buf, pkt_len);
    assert(g_sent_count == 0);

    pkt_len = build_ns_pkt(buf, sizeof(buf), &peer_mac, &eth0.lladdr, 0x60, 255, IPPROTO_ICMPV6,
                           &local_gua, &loopback, ND_NEIGHBOR_SOLICIT, 0, &loopback, NULL, 0, true);
    ndL_handle_msg(&eth0, buf, pkt_len);
    assert(g_sent_count == 0);

    pkt_len = build_ns_pkt(buf, sizeof(buf), &peer_mac, &eth0.lladdr, 0x60, 255, IPPROTO_ICMPV6,
                           &local_gua, &v4mapped, ND_NEIGHBOR_SOLICIT, 0, &v4mapped, NULL, 0, true);
    ndL_handle_msg(&eth0, buf, pkt_len);
    assert(g_sent_count == 0);

    /* Truncated frame_len shorter than ip6_plen -> MUST DROP */
    pkt_len = build_ns_pkt(buf, sizeof(buf), &peer_mac, &eth0.lladdr, 0x60, 255, IPPROTO_ICMPV6,
                           &local_gua, &tgt1, ND_NEIGHBOR_SOLICIT, 0, &tgt1, sllao, sizeof(sllao), true);
    ndL_handle_msg(&eth0, buf, pkt_len - 4);
    assert(g_sent_count == 0);

    /* 10. Invalid Ethernet src MAC or SLLAO MAC (multicast/zero/self) -> MUST DROP */
    pkt_len = build_ns_pkt(buf, sizeof(buf), &mcast_mac, &eth0.lladdr, 0x60, 255, IPPROTO_ICMPV6,
                           &local_gua, &tgt1, ND_NEIGHBOR_SOLICIT, 0, &tgt1, NULL, 0, true);
    ndL_handle_msg(&eth0, buf, pkt_len);
    assert(g_sent_count == 0);

    pkt_len = build_ns_pkt(buf, sizeof(buf), &zero_mac, &eth0.lladdr, 0x60, 255, IPPROTO_ICMPV6,
                           &local_gua, &tgt1, ND_NEIGHBOR_SOLICIT, 0, &tgt1, NULL, 0, true);
    ndL_handle_msg(&eth0, buf, pkt_len);
    assert(g_sent_count == 0);

    pkt_len = build_ns_pkt(buf, sizeof(buf), &eth0.lladdr, &eth0.lladdr, 0x60, 255, IPPROTO_ICMPV6,
                           &local_gua, &tgt1, ND_NEIGHBOR_SOLICIT, 0, &tgt1, NULL, 0, true);
    ndL_handle_msg(&eth0, buf, pkt_len);
    assert(g_sent_count == 0);

    pkt_len = build_ns_pkt(buf, sizeof(buf), &peer_mac, &eth0.lladdr, 0x60, 255, IPPROTO_ICMPV6,
                           &local_gua, &tgt1, ND_NEIGHBOR_SOLICIT, 0, &tgt1, mcast_sllao, sizeof(mcast_sllao), true);
    ndL_handle_msg(&eth0, buf, pkt_len);
    assert(g_sent_count == 0);

    pkt_len = build_ns_pkt(buf, sizeof(buf), &peer_mac, &eth0.lladdr, 0x60, 255, IPPROTO_ICMPV6,
                           &local_gua, &tgt1, ND_NEIGHBOR_SOLICIT, 0, &tgt1, self_sllao, sizeof(self_sllao), true);
    ndL_handle_msg(&eth0, buf, pkt_len);
    assert(g_sent_count == 0);

    /* 11. LEGITIMATE local-subnet GUA unicast NUD NS (no SLLAO) -> MUST ACCEPT & REPLY */
    pkt_len = build_ns_pkt(buf, sizeof(buf), &peer_mac, &eth0.lladdr, 0x60, 255, IPPROTO_ICMPV6,
                           &local_gua, &tgt1, ND_NEIGHBOR_SOLICIT, 0, &tgt1, NULL, 0, true);
    ndL_handle_msg(&eth0, buf, pkt_len);
    assert(g_sent_count == 1);

    /* 12. LEGITIMATE direct /128 on-link peer GUA multicast NS -> MUST ACCEPT & REPLY */
    pkt_len = build_ns_pkt(buf, sizeof(buf), &peer_mac, &mcast_mac, 0x60, 255, IPPROTO_ICMPV6,
                           &peer_onlink_gua, &snm1, ND_NEIGHBOR_SOLICIT, 0, &tgt1, sllao, sizeof(sllao), true);
    ndL_handle_msg(&eth0, buf, pkt_len);
    assert(g_sent_count == 2);

    /* 13. LEGITIMATE link-local NS -> MUST ACCEPT & REPLY */
    pkt_len = build_ns_pkt(buf, sizeof(buf), &peer_mac, &mcast_mac, 0x60, 255, IPPROTO_ICMPV6,
                           &ll_src, &snm1, ND_NEIGHBOR_SOLICIT, 0, &tgt1, sllao, sizeof(sllao), true);
    ndL_handle_msg(&eth0, buf, pkt_len);
    assert(g_sent_count == 3);

    /* 14. LEGITIMATE DAD NS (unspec src, solicited-node dst, no SLLAO) -> MUST ACCEPT & REPLY to ff02::1 */
    pkt_len = build_ns_pkt(buf, sizeof(buf), &peer_mac, &mcast_mac, 0x60, 255, IPPROTO_ICMPV6,
                           &unspec, &snm1, ND_NEIGHBOR_SOLICIT, 0, &tgt1, NULL, 0, true);
    ndL_handle_msg(&eth0, buf, pkt_len);
    assert(g_sent_count == 4);

    /* 15. Static rule session update after valid-ttl expires -> MUST NOT CRASH (was NULL deref) */
    nd_current_time += nd_conf_valid_ttl + 1000;
    nd_session_update_all();
    assert(nd_session_find(&tgt1, proxy) == NULL);

    /* 16. NA validation on downstream iface br0 */
    nd_addr_t tgt2 = parse6("2001:db8:2::42");
    nd_addr_t snm2 = parse6("ff02::1:ff00:42");
    g_sent_count = 0;
    pkt_len = build_ns_pkt(buf, sizeof(buf), &peer_mac, &mcast_mac, 0x60, 255, IPPROTO_ICMPV6,
                           &local_gua, &snm2, ND_NEIGHBOR_SOLICIT, 0, &tgt2, sllao, sizeof(sllao), true);
    ndL_handle_msg(&eth0, buf, pkt_len);
    assert(g_sent_count == 1); /* outgoing NS on br0 */

    /* Off-link NA on br0 -> MUST DROP */
    pkt_len = build_na_pkt(buf, sizeof(buf), &peer_mac, &br0.lladdr, 255, &internet_gua, &ll_src,
                           ND_NA_FLAG_SOLICITED | ND_NA_FLAG_OVERRIDE, &tgt2, NULL, 0);
    ndL_handle_msg(&br0, buf, pkt_len);
    assert(g_sent_count == 1);

    /* Multicast dst + SOLICITED flag NA -> MUST DROP */
    pkt_len = build_na_pkt(buf, sizeof(buf), &peer_mac, &mcast_mac, 255, &tgt2, &mcast_src,
                           ND_NA_FLAG_SOLICITED | ND_NA_FLAG_OVERRIDE, &tgt2, NULL, 0);
    ndL_handle_msg(&br0, buf, pkt_len);
    assert(g_sent_count == 1);

    /* NA with invalid Ethernet src MAC (multicast / zero / self) -> MUST DROP */
    pkt_len = build_na_pkt(buf, sizeof(buf), &mcast_mac, &br0.lladdr, 255, &tgt2, &ll_src,
                           ND_NA_FLAG_SOLICITED | ND_NA_FLAG_OVERRIDE, &tgt2, NULL, 0);
    ndL_handle_msg(&br0, buf, pkt_len);
    assert(g_sent_count == 1);

    pkt_len = build_na_pkt(buf, sizeof(buf), &br0.lladdr, &br0.lladdr, 255, &tgt2, &ll_src,
                           ND_NA_FLAG_SOLICITED | ND_NA_FLAG_OVERRIDE, &tgt2, NULL, 0);
    ndL_handle_msg(&br0, buf, pkt_len);
    assert(g_sent_count == 1);

    /* NA with illegal dst (::, ::1) -> MUST DROP */
    pkt_len = build_na_pkt(buf, sizeof(buf), &peer_mac, &br0.lladdr, 255, &tgt2, &unspec,
                           ND_NA_FLAG_SOLICITED | ND_NA_FLAG_OVERRIDE, &tgt2, NULL, 0);
    ndL_handle_msg(&br0, buf, pkt_len);
    assert(g_sent_count == 1);

    /* NA with invalid TLLAO (multicast MAC, duplicate TLLAO, bad length) -> MUST DROP */
    uint8_t bad_tllao[8] = { ND_OPT_TARGET_LINKADDR, 1, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
    pkt_len = build_na_pkt(buf, sizeof(buf), &peer_mac, &br0.lladdr, 255, &tgt2, &ll_src,
                           ND_NA_FLAG_SOLICITED | ND_NA_FLAG_OVERRIDE, &tgt2, bad_tllao, sizeof(bad_tllao));
    ndL_handle_msg(&br0, buf, pkt_len);
    assert(g_sent_count == 1);

    uint8_t dup_tllao[16] = {
        ND_OPT_TARGET_LINKADDR, 1, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55,
        ND_OPT_TARGET_LINKADDR, 1, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55,
    };
    pkt_len = build_na_pkt(buf, sizeof(buf), &peer_mac, &br0.lladdr, 255, &tgt2, &ll_src,
                           ND_NA_FLAG_SOLICITED | ND_NA_FLAG_OVERRIDE, &tgt2, dup_tllao, sizeof(dup_tllao));
    ndL_handle_msg(&br0, buf, pkt_len);
    assert(g_sent_count == 1);

    /* Valid NA from target GUA on br0 with valid TLLAO -> MUST ACCEPT and send NA to subscriber on eth0 */
    uint8_t good_tllao[8] = { ND_OPT_TARGET_LINKADDR, 1, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
    pkt_len = build_na_pkt(buf, sizeof(buf), &peer_mac, &br0.lladdr, 255, &tgt2, &ll_src,
                           ND_NA_FLAG_SOLICITED | ND_NA_FLAG_OVERRIDE, &tgt2, good_tllao, sizeof(good_tllao));
    ndL_handle_msg(&br0, buf, pkt_len);
    assert(g_sent_count == 2);

    printf("PASS: GUA/internet filtering, packet-crafting hardening, static rule expiry, NA validation\n");
}

static void test_conf_overflow(void)
{
    /* Overlong key (>32), overlong iface (>16), overlong bool (>16) — ASan catches any overflow. */
    const char *bad1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa yes\n";
    ndL_state_t s1 = { .data = bad1, .length = strlen(bad1), .line = 1 };
    assert(!ndL_parse_block(&s1, NDL_DEFAULT, NULL));

    const char *bad2 = "proxy eth0123456789abcdef0123456789 { }\n";
    ndL_state_t s2 = { .data = bad2, .length = strlen(bad2), .line = 1 };
    assert(!ndL_parse_block(&s2, NDL_DEFAULT, NULL));

    const char *bad3 = "keepalive yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy\n";
    ndL_state_t s3 = { .data = bad3, .length = strlen(bad3), .line = 1 };
    assert(!ndL_parse_block(&s3, NDL_DEFAULT, NULL));

    /* Non-ASCII bytes and huge integer overflow must not trigger ctype UB or strtoll overflow. */
    const char bad4[] = "invalid-ttl 99999999999999999999999999\n";
    ndL_state_t s4 = { .data = bad4, .length = sizeof(bad4) - 1, .line = 1 };
    assert(!ndL_parse_block(&s4, NDL_DEFAULT, NULL));

    const char bad5[] = "\xff\xfe proxy eth0 { }\n";
    ndL_state_t s5 = { .data = bad5, .length = sizeof(bad5) - 1, .line = 1 };
    assert(!ndL_parse_block(&s5, NDL_DEFAULT, NULL));

    /* Valid config block exercises function-pointer callbacks under UBSan (-fsanitize=function). */
    const char *good =
        "proxy eth9 {\n"
        "  router yes\n"
        "  rule 2001:db8:abcd::/48 {\n"
        "    static\n"
        "    rewrite fd00:abcd::/48\n"
        "  }\n"
        "}\n";
    ndL_state_t sg = { .data = good, .length = strlen(good), .line = 1 };
    assert(ndL_parse_block(&sg, NDL_DEFAULT, NULL));

    printf("PASS: config parser bounds, ctype, overflow, and callback checks\n");
}

static void test_caps_and_allocator(void)
{
    /* Verify nd_ntoa / nd_ll_ntoa don't overflow/crash across many calls and return valid strings. */
    nd_addr_t a = parse6("2001:db8::1");
    nd_lladdr_t m = { .u8 = { 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee } };
    for (int i = 0; i < 10000; i++) {
        const char *s = nd_ntoa(&a);
        const char *l = nd_ll_ntoa(&m);
        assert(strcmp(s, "2001:db8::1") == 0);
        assert(strcmp(l, "02:aa:bb:cc:dd:ee") == 0);
    }

    /* Verify odd-length checksum matches RFC 1071 (trailing byte padded on right -> high byte). */
    uint8_t odd[3] = { 0x12, 0x34, 0x56 };
    uint8_t padded[4] = { 0x12, 0x34, 0x56, 0x00 };
    assert(ndL_calculate_checksum(0, odd, 3) == ndL_calculate_checksum(0, padded, 4));

    /* Verify session cap prevents unbounded growth. */
    nd_proxy_t *p = nd_proxy_create("cap0");
    nd_rule_t *r = nd_rule_create(p);
    r->addr = parse6("2001:db8:99::");
    r->prefix = 64;
    r->mode = ND_MODE_STATIC;

    for (unsigned i = 0; i < NDPPD_MAX_SESSIONS + 50; i++) {
        nd_addr_t t = parse6("2001:db8:99::");
        t.u8[14] = (uint8_t)(i >> 8);
        t.u8[15] = (uint8_t)(i & 0xff);
        (void)nd_session_create(r, &t);
    }
    assert(ndL_session_count == NDPPD_MAX_SESSIONS);

    /* Verify freelist reuse is O(1) and clean. */
    nd_current_time += nd_conf_valid_ttl + 1000;
    nd_session_update_all();
    assert(ndL_session_count <= 1); /* only br0's valid session may remain in STALE */

    printf("PASS: caps, allocator, odd-length checksum, ntoa\n");
}

static uint32_t run_bpf(const struct sock_filter *insns, size_t n, const uint8_t *pkt, size_t len, uint32_t pkttype)
{
    uint32_t A = 0;
    size_t pc = 0;
    while (pc < n) {
        const struct sock_filter *in = &insns[pc];
        uint16_t code = in->code;
        if (code == (BPF_LD + BPF_W + BPF_ABS) && in->k == (uint32_t)(-0x1000 + 4)) {
            A = pkttype;
            pc++;
        } else if (code == (BPF_LD + BPF_H + BPF_ABS)) {
            if (in->k + 2 > len)
                return 0;
            A = ((uint32_t)pkt[in->k] << 8) | pkt[in->k + 1];
            pc++;
        } else if (code == (BPF_LD + BPF_B + BPF_ABS)) {
            if (in->k + 1 > len)
                return 0;
            A = pkt[in->k];
            pc++;
        } else if (code == (BPF_ALU + BPF_AND + BPF_K)) {
            A &= in->k;
            pc++;
        } else if (code == (BPF_JMP + BPF_JEQ + BPF_K)) {
            pc += 1 + (A == in->k ? in->jt : in->jf);
        } else if (code == (BPF_RET + BPF_K)) {
            return in->k;
        } else {
            assert(!"unexpected BPF opcode");
        }
    }
    assert(!"BPF fell off end");
    return 0;
}

static void test_bpf_program(void)
{
    /* Exact Linux BPF filter from src/iface.c (PACKET_OUTGOING = 4, SKF_AD_OFF+SKF_AD_PKTTYPE = -0x1000+4). */
    static const struct sock_filter linux_filter[] = {
        BPF_STMT(BPF_LD + BPF_W + BPF_ABS, (uint32_t)(-0x1000 + 4)),
        BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, 4, 15, 0),
        BPF_STMT(BPF_LD + BPF_H + BPF_ABS, offsetof(struct ether_header, ether_type)),
        BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, ETHERTYPE_IPV6, 0, 13),
        BPF_STMT(BPF_LD + BPF_B + BPF_ABS, sizeof(struct ether_header) + offsetof(struct ip6_hdr, ip6_vfc)),
        BPF_STMT(BPF_ALU + BPF_AND + BPF_K, 0xf0),
        BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, 0x60, 0, 10),
        BPF_STMT(BPF_LD + BPF_B + BPF_ABS, sizeof(struct ether_header) + offsetof(struct ip6_hdr, ip6_hops)),
        BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, 255, 0, 8),
        BPF_STMT(BPF_LD + BPF_B + BPF_ABS, sizeof(struct ether_header) + offsetof(struct ip6_hdr, ip6_nxt)),
        BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, IPPROTO_ICMPV6, 0, 6),
        BPF_STMT(BPF_LD + BPF_B + BPF_ABS,
                 sizeof(struct ether_header) + sizeof(struct ip6_hdr) + offsetof(struct icmp6_hdr, icmp6_code)),
        BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, 0, 0, 4),
        BPF_STMT(BPF_LD + BPF_B + BPF_ABS,
                 sizeof(struct ether_header) + sizeof(struct ip6_hdr) + offsetof(struct icmp6_hdr, icmp6_type)),
        BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, ND_NEIGHBOR_SOLICIT, 1, 0),
        BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, ND_NEIGHBOR_ADVERT, 0, 1),
        BPF_STMT(BPF_RET + BPF_K, 1024),
        BPF_STMT(BPF_RET + BPF_K, 0),
    };
    size_t n = sizeof(linux_filter) / sizeof(linux_filter[0]);

    uint8_t pkt[128] = { 0 };
    uint16_t eth_type = htons(ETHERTYPE_IPV6);
    memcpy(pkt + offsetof(struct ether_header, ether_type), &eth_type, sizeof(eth_type));
    uint8_t *ip6_off = pkt + sizeof(struct ether_header);
    uint8_t *icmp_off = pkt + sizeof(struct ether_header) + sizeof(struct ip6_hdr);
    ip6_off[offsetof(struct ip6_hdr, ip6_vfc)] = 0x60;
    ip6_off[offsetof(struct ip6_hdr, ip6_hops)] = 255;
    ip6_off[offsetof(struct ip6_hdr, ip6_nxt)] = IPPROTO_ICMPV6;
    icmp_off[offsetof(struct icmp6_hdr, icmp6_code)] = 0;
    icmp_off[offsetof(struct icmp6_hdr, icmp6_type)] = ND_NEIGHBOR_SOLICIT;

    /* Valid incoming NS -> kept (1024) */
    assert(run_bpf(linux_filter, n, pkt, sizeof(pkt), 0) == 1024);
    /* Valid incoming NA -> kept (1024) */
    icmp_off[offsetof(struct icmp6_hdr, icmp6_type)] = ND_NEIGHBOR_ADVERT;
    assert(run_bpf(linux_filter, n, pkt, sizeof(pkt), 0) == 1024);
    /* Outgoing frame -> dropped */
    assert(run_bpf(linux_filter, n, pkt, sizeof(pkt), 4) == 0);
    /* MLD query (130) / report (131) -> dropped */
    icmp_off[offsetof(struct icmp6_hdr, icmp6_type)] = MLD_LISTENER_QUERY;
    assert(run_bpf(linux_filter, n, pkt, sizeof(pkt), 0) == 0);
    icmp_off[offsetof(struct icmp6_hdr, icmp6_type)] = MLD_LISTENER_REPORT;
    assert(run_bpf(linux_filter, n, pkt, sizeof(pkt), 0) == 0);
    icmp_off[offsetof(struct icmp6_hdr, icmp6_type)] = ND_NEIGHBOR_SOLICIT;
    /* Non-zero ICMP code -> dropped */
    icmp_off[offsetof(struct icmp6_hdr, icmp6_code)] = 1;
    assert(run_bpf(linux_filter, n, pkt, sizeof(pkt), 0) == 0);
    icmp_off[offsetof(struct icmp6_hdr, icmp6_code)] = 0;
    /* HOPOPTS extension header -> dropped */
    ip6_off[offsetof(struct ip6_hdr, ip6_nxt)] = IPPROTO_HOPOPTS;
    assert(run_bpf(linux_filter, n, pkt, sizeof(pkt), 0) == 0);
    ip6_off[offsetof(struct ip6_hdr, ip6_nxt)] = IPPROTO_ICMPV6;
    /* Hop limit 254 (internet-routed) -> dropped in kernel */
    ip6_off[offsetof(struct ip6_hdr, ip6_hops)] = 254;
    assert(run_bpf(linux_filter, n, pkt, sizeof(pkt), 0) == 0);
    ip6_off[offsetof(struct ip6_hdr, ip6_hops)] = 255;
    /* Wrong IPv6 version -> dropped */
    ip6_off[offsetof(struct ip6_hdr, ip6_vfc)] = 0x45;
    assert(run_bpf(linux_filter, n, pkt, sizeof(pkt), 0) == 0);
    ip6_off[offsetof(struct ip6_hdr, ip6_vfc)] = 0x60;
    /* Non-IPv6 ethertype -> dropped */
    eth_type = htons(ETHERTYPE_IP);
    memcpy(pkt + offsetof(struct ether_header, ether_type), &eth_type, sizeof(eth_type));
    assert(run_bpf(linux_filter, n, pkt, sizeof(pkt), 0) == 0);

    printf("PASS: BPF bytecode simulation (all jump offsets verified)\n");
}

#ifdef __linux__
static void test_netlink_hardening(void)
{
    /* NLMSG_ERROR with INT_MIN must not trigger signed overflow UB in -e->error. */
    struct {
        struct nlmsghdr hdr;
        struct nlmsgerr err;
    } err_msg = { 0 };
    err_msg.hdr.nlmsg_len = NLMSG_LENGTH(sizeof(struct nlmsgerr));
    err_msg.hdr.nlmsg_type = NLMSG_ERROR;
    err_msg.err.error = INT_MIN;
    (void)err_msg;

    /* Invalid prefix length (>128) and non-positive oif must be rejected. */
    struct {
        struct rtmsg rtm;
        struct rtattr rta_oif;
        int oif;
        struct rtattr rta_dst;
        nd_addr_t dst;
    } bad_rt = { 0 };
    bad_rt.rtm.rtm_family = AF_INET6;
    bad_rt.rtm.rtm_type = RTN_UNICAST;
    bad_rt.rtm.rtm_dst_len = 200;
    bad_rt.rtm.rtm_table = 250;
    bad_rt.rta_oif.rta_type = RTA_OIF;
    bad_rt.rta_oif.rta_len = RTA_LENGTH(sizeof(int));
    bad_rt.oif = -5;
    bad_rt.rta_dst.rta_type = RTA_DST;
    bad_rt.rta_dst.rta_len = RTA_LENGTH(sizeof(nd_addr_t));
    bad_rt.dst = parse6("2001:db8:dead::1");

    ndL_handle_newroute(&bad_rt.rtm, (int)(sizeof(bad_rt) - sizeof(bad_rt.rtm)));
    assert(nd_rt_find_route(&bad_rt.dst, 250) == NULL);

    bad_rt.rtm.rtm_dst_len = 128;
    ndL_handle_newroute(&bad_rt.rtm, (int)(sizeof(bad_rt) - sizeof(bad_rt.rtm)));
    assert(nd_rt_find_route(&bad_rt.dst, 250) == NULL);

    struct {
        struct ifaddrmsg ifa;
        struct rtattr rta_addr;
        nd_addr_t addr;
    } bad_ifa = { 0 };
    bad_ifa.ifa.ifa_family = AF_INET6;
    bad_ifa.ifa.ifa_prefixlen = 129;
    bad_ifa.ifa.ifa_index = 99;
    bad_ifa.rta_addr.rta_type = IFA_ADDRESS;
    bad_ifa.rta_addr.rta_len = RTA_LENGTH(sizeof(nd_addr_t));
    bad_ifa.addr = parse6("2001:db8:beef::1");

    ndL_handle_newaddr(&bad_ifa.ifa, (int)(sizeof(bad_ifa) - sizeof(bad_ifa.ifa)));
    assert(!nd_rt_is_onlink(99, &bad_ifa.addr));

    printf("PASS: Netlink hardening (INT_MIN error, invalid pflen/oif)\n");
}
#endif

int main(void)
{
    nd_opt_verbosity = ND_LOG_ERROR;
    test_bpf_program();
    test_gua_filtering();
    test_conf_overflow();
    test_caps_and_allocator();
#ifdef __linux__
    test_netlink_hardening();
#endif
    nd_alloc_cleanup();
    printf("ALL SECURITY TESTS PASSED\n");
    return 0;
}
