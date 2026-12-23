# Deployment Artifacts (`al3x38-intent-guard` v1.6.4)

1. **`docker-compose.yml`** - Full 4-service stack (`intent-guard` daemon + `/metrics`, `llm-proxy` HTTP gateway, `prometheus`, and `grafana`).
2. **`Dockerfile`** - Slim Python 3.12 container compiling the native C++20 SIMD core (`intent_core.so`) at build time.
3. **`prometheus.yml`** - Scrape configuration polling `intent-guard:9108/metrics` every 5 seconds.
4. **`grafana/provisioning/` & `grafana/dashboards/al3x38_intent_guard.json`** - Auto-provisioned Prometheus datasource and 6-panel security dashboard.
5. **`al3x38_xdp_filter.c`** - Linux eBPF / XDP kernel packet drop program reading pinned `BPF_MAP_TYPE_HASH` (`/sys/fs/bpf/al3x38_blocked_ips`).
6. **`al3x38-intent-guard.service`** - Hardened Linux `systemd` service unit for bare-metal host protection.
