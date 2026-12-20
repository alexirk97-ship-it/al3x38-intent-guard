// SPDX-License-Identifier: GPL-2.0 OR MIT
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <bpf/bpf_helpers.h>

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, __u32);
    __type(value, __u64);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} al3x38_blocked_ips SEC(".maps");

SEC("xdp")
int al3x38_xdp_drop_blocked(struct xdp_md *ctx) {
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end || eth->h_proto != __constant_htons(ETH_P_IP))
        return XDP_PASS;
    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return XDP_PASS;
    __u32 src_ip = ip->saddr;
    __u64 *cnt = bpf_map_lookup_elem(&al3x38_blocked_ips, &src_ip);
    if (cnt) {
        __sync_fetch_and_add(cnt, 1);
        return XDP_DROP;
    }
    __u32 dst_ip = ip->daddr;
    cnt = bpf_map_lookup_elem(&al3x38_blocked_ips, &dst_ip);
    if (cnt) {
        __sync_fetch_and_add(cnt, 1);
        return XDP_DROP;
    }
    return XDP_PASS;
}

char _license[] SEC("license") = "Dual MIT/GPL";
