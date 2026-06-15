# FlowSentinel — Local Observability Stack

This directory ships a ready-to-run Prometheus + Grafana stack that
scrapes the daemon's `/metrics` exporter and renders the included
dashboard. Useful for local demos, threshold-tuning sessions, and
recording GIFs for your portfolio.

## Quick start

```bash
# 1. Enable the Prometheus exporter in the daemon's config.
#    The example config already has it disabled; add:
#      "prometheus": { "enabled": true, "bind_address": "0.0.0.0", "port": 9090 }
#    (Use 0.0.0.0 inside the docker network so Prometheus can reach it.)

# 2. Start the dev container + Prometheus + Grafana.
docker compose --profile observability up -d

# 3. Build + run the daemon inside the dev container (live or against a
#    flood pcap).
docker compose exec dev bash /workspace/scripts/demo.sh enforce

# 4. Open Grafana:  http://localhost:3000  (anonymous Editor login).
#    The "FlowSentinel" dashboard is auto-provisioned. Refresh every 5s
#    is on by default; the time range starts at the last 15 minutes.
```

## What you see

The included dashboard (`grafana_dashboard.json`) has seven panels:

1. **Packet rate by protocol** — `rate(flowsentinel_packets_total[1m])` split by `protocol` label. Shows the capture path actually working and which protocols dominate.
2. **Alerts per 5m by detector** — `increase(flowsentinel_alerts_total[5m])` split by `detector`. Operators watch this to spot attack onset.
3. **Tracked sources gauge** — `flowsentinel_tracked_sources` with the 100-source cap from DD-016. Bar fills red as the cap approaches.
4. **Untracked overflow rate** — `rate(flowsentinel_untracked_overflow_total[5m])`. Non-zero means the operator should raise the cap or migrate to LRU eviction (DD-014, DD-032 future).
5. **Mitigation outcomes per 5m** — `flowsentinel_mitigation_total` split by `outcome` (dry-run / block / whitelisted / block-failed). Shows the controller's actual impact.
6. **Malformed packets/s stat** — `rate(flowsentinel_malformed_packets_total[1m])`. Should be ≈0 in steady state; spikes mean the decoder is rejecting traffic — investigate.
7. **SIGHUP reload history** — `flowsentinel_reloads_total` by `result` (ok / failed). Lets operators see config reload history at a glance.

## Customising

The dashboard JSON is provisioned via Grafana's file-based provisioning.
`updateIntervalSeconds: 10` in `grafana_dashboards.yml` means edits
made in Grafana's UI overwrite the JSON file on the next reload — so
you can iterate visually, then commit the result back.

For production, copy the JSON into your existing Grafana via the
import dialog; the only datasource template variable is `${DS_PROMETHEUS}`
which you point at your existing Prometheus.

## Notes on the metrics

All metric names are documented in `include/flowsentinel/observability/prometheus_exporter.hpp`
(MetricsSnapshot struct). The exporter renders only counters and gauges
— no histograms or summaries yet. That's a Week 3 follow-up alongside
the eBPF/XDP work which will expose per-stage latency.
