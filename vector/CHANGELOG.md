# 0.1.5

Vector 0.63.0 (`docker.io/timberio/vector`, tag `0.63.0-debian`).

- The icon names its source, Vector's press kit, and its license, MPL-2.0.

# 0.1.4

Vector 0.63.0 (`docker.io/timberio/vector`, tag `0.63.0-debian`).

- An icon for the add-on list: Vector's mark on a dark rounded tile.

# 0.1.3

Vector 0.63.0 (`docker.io/timberio/vector`, tag `0.63.0-debian`).

- Basic or bearer authentication needs TLS: a destination with an `http://` address is refused when it sets
  authentication, as the credential and the logs would cross the network in cleartext. Plain HTTP without
  authentication still works.
- A destination's disk buffer belongs to its name and recipient: changing a destination's name, type, address or TLS
  starts a new, empty buffer, and the logs queued for the old one are dropped instead of being sent to the new
  recipient. When Vector starts, it deletes each disk buffer whose name neither the generated configuration nor
  the custom YAML mentions any more, so a changed or removed destination's buffer no longer stays on disk. Each disk buffer starts empty once after the
  update, and the buffers of earlier versions are deleted.

# 0.1.2

Vector 0.63.0 (`docker.io/timberio/vector`, tag `0.63.0-debian`).

- Each destination keeps its own password or token in the secret store, entered with the destination, instead of
  naming one of four shared credentials on a Credentials page, which is gone.
- A destination's CA certificate is chosen from Andaru's CAs instead of pasted as PEM; Andaru places it without its
  private key.
- Destinations set up with an earlier version need their password or token entered, and their CA chosen, again.

# 0.1.1

Vector 0.63.0 (`docker.io/timberio/vector`, tag `0.63.0-debian`).

- Vector resumes reading the journal where it stopped, in the previous boot too, rather than at the start of the
  current one: logs written while it was stopped, such as during a reboot, are sent after it.
- Logs Vector has read but not yet sent survive Vector stopping (a reboot, a settings change, an update) only in a disk
  buffer; a memory buffer loses them. A full disk buffer with several destinations still drops its newest logs.

# 0.1.0

Vector 0.63.0 (`docker.io/timberio/vector`, tag `0.63.0-debian`).

- Reads the box's journal through Andaru's read-only journal grant, and sends the firewall, DHCP, DNS and Andaru logs,
  and optionally the other add-ons' logs, as the Logs screen selects them. It reads the current boot only.
- Destinations: Vector, Loki, Elasticsearch or OpenSearch, HTTP and OpenTelemetry (OTLP over HTTP), each with TLS and
  its own CA, basic or bearer authentication from the secret store, and an optional disk buffer.
- Custom Vector YAML, loaded beside the generated configuration.
- Vector's own metrics in System → Metrics.
