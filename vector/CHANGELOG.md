# 0.1.1

Vector 0.63.0 (`docker.io/timberio/vector`, tag `0.63.0-debian`).

- Logs written before a reboot and not yet sent are sent after it: Vector resumes from where it stopped, in the
  previous boot too, rather than at the start of the current one. It starts at the end of the journal only when first
  installed, and keeps that place until a log has been read, or, with the acknowledgements below, sent.
- With one destination, or a disk buffer on every destination, Vector marks a log as done only once the destination
  has it, or its disk buffer: logs still waiting in memory when the box reboots are sent after it, and one sent just
  before may be sent again. With several destinations, one of them with a memory buffer, logs waiting in memory when
  the box reboots are lost, as before.

# 0.1.0

Vector 0.63.0 (`docker.io/timberio/vector`, tag `0.63.0-debian`).

- Reads the box's journal through Andaru's read-only journal grant, and sends the firewall, DHCP, DNS and Andaru logs,
  and optionally the other add-ons' logs, as the Logs screen selects them. It reads the current boot only.
- Destinations: Vector, Loki, Elasticsearch or OpenSearch, HTTP and OpenTelemetry (OTLP over HTTP), each with TLS and
  its own CA, basic or bearer authentication from the secret store, and an optional disk buffer.
- Custom Vector YAML, loaded beside the generated configuration.
- Vector's own metrics in System → Metrics.
