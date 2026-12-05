# 0.1.1

Vector 0.63.0 (`docker.io/timberio/vector`, tag `0.63.0-debian`).

- Vector resumes reading the journal where it stopped, in the previous boot too, rather than at the start of the
  current one: logs written while it was stopped, such as during a reboot, are sent after it.
- Logs read but not yet sent when the box reboots are sent after it only from a disk buffer; a memory buffer loses
  them, and a full disk buffer with several destinations drops its newest logs, as before.

# 0.1.0

Vector 0.63.0 (`docker.io/timberio/vector`, tag `0.63.0-debian`).

- Reads the box's journal through Andaru's read-only journal grant, and sends the firewall, DHCP, DNS and Andaru logs,
  and optionally the other add-ons' logs, as the Logs screen selects them. It reads the current boot only.
- Destinations: Vector, Loki, Elasticsearch or OpenSearch, HTTP and OpenTelemetry (OTLP over HTTP), each with TLS and
  its own CA, basic or bearer authentication from the secret store, and an optional disk buffer.
- Custom Vector YAML, loaded beside the generated configuration.
- Vector's own metrics in System → Metrics.
