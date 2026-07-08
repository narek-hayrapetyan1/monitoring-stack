# Full-Stack Observability & Security Monitoring with Docker

This project provisions three observability lanes:

- Metrics: Prometheus, node-exporter, cAdvisor
- Logs: Vector to Loki
- Security: Trivy host scanner and Trivy container watcher

## Run

```bash
docker compose up -d --build
```

## URLs

- Grafana: http://localhost:9000, admin/admin
- Prometheus: http://localhost:9090
- Loki: http://localhost:3100/ready
- node-exporter: http://localhost:9100/metrics
- cAdvisor: http://localhost:8085
- Trivy watcher JSON API: http://localhost:8090/scans
- Trivy watcher metrics: http://localhost:8086/metrics

## Grafana manual data sources

Open Grafana at http://localhost:9000.

1. Go to Connections > Data sources > Add data source.
2. Add Prometheus:
   - URL: http://prometheus:9090
   - Set as default: enabled
3. Add Loki:
   - URL: http://loki:3100

## Validation commands

```bash
docker compose ps
curl http://localhost:9090/-/ready
curl http://localhost:3100/ready
curl http://localhost:8090/scans
curl http://localhost:8086/metrics | grep trivy_container_image
curl http://localhost:9100/metrics | grep trivy_host
```

Start a test container to trigger the dynamic watcher:

```bash
docker run --rm hello-world
curl http://localhost:8090/scans
```

## Notes

- Vector reads Docker logs from `/var/run/docker.sock` and excludes the monitoring containers to avoid feedback loops.
- The host scanner writes `/textfile/trivy_host.prom`; node-exporter exposes it through the textfile collector.
- The watcher scans already-running containers on boot and any new container on Docker `start` events.
