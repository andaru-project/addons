# 0.1.8

Vector 0.64.0.

# 0.1.7

Vector 0.63.0.

- The Firewall source sends the packets that firewall rules log again. Andaru had moved them to a journal of their own, which the add-on did not read.
- The Andaru source sends the logs of all of Andaru's own programs, chosen as System › Logs chooses them.

# 0.1.6

Vector 0.63.0.

- Sends the logs you select to one or more destinations: Vector, Loki, Elasticsearch or OpenSearch, HTTP, or OpenTelemetry (OTLP over HTTP).
- Each destination can use TLS with its own CA. All types but Vector can also sign in with a password or token, which stays in Andaru's secret store.
- Logs written while Vector was stopped, such as during a reboot, are sent when it starts again.
- An optional disk buffer keeps logs a destination has not taken yet, across restarts too.
- Custom Vector YAML, loaded beside the settings, for more transforms and destinations.
- Vector's own metrics in System › Metrics.
