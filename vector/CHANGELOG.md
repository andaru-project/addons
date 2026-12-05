# 0.1.0

Vector 0.63.0 (`docker.io/timberio/vector`, tag `0.63.0-debian`).

- Reads the box's journal through Andaru's read-only journal grant, and sends the firewall, DHCP, DNS and Andaru logs,
  and optionally the other add-ons' logs, as the Logs screen selects them. It reads the current boot only.
- Destinations: Vector, Loki, Elasticsearch or OpenSearch, HTTP and OpenTelemetry (OTLP over HTTP), each with TLS and
  its own CA, basic or bearer authentication from the secret store, and an optional disk buffer.
- Custom Vector YAML, loaded beside the generated configuration.
- Vector's own metrics in System → Metrics.
