# 0.1.6

Vector 0.63.0.

- Sends the logs you select to one or more destinations: Vector, Loki, Elasticsearch or OpenSearch, HTTP, or OpenTelemetry (OTLP over HTTP).
- Each destination can use TLS with its own CA. All types but Vector can also sign in with a password or token, which stays in Andaru's secret store.
- Logs written while Vector was stopped, such as during a reboot, are sent when it starts again.
- An optional disk buffer keeps logs a destination has not taken yet, across restarts too.
- Custom Vector YAML, loaded beside the settings, for more transforms and destinations.
- Vector's own metrics in System › Metrics.
