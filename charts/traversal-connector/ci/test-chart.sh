#!/usr/bin/env bash
set -euo pipefail

chart_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
fixtures="$chart_dir/ci"
tmp_dir=$(mktemp -d)
trap 'rm -rf "$tmp_dir"' EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

assert_contains() {
  local file=$1 expected=$2
  [[ "$(< "$file")" == *"$expected"* ]] || fail "expected '$expected' in $file"
}

assert_not_contains() {
  local file=$1 unexpected=$2
  if grep -Fq -- "$unexpected" "$file"; then
    fail "did not expect '$unexpected' in $file"
  fi
}

assert_connector_image() {
  local file=$1 expected=$2 actual
  actual=$(awk '/^        - name: connector$/ { getline; sub(/^          image: /, ""); print; exit }' "$file")
  [[ "$actual" == "\"$expected\"" ]] || fail "expected connector image '$expected' in $file, got $actual"
}

render() {
  local name=$1 values=$2
  shift 2
  helm template "$name" "$chart_dir" -f "$values" "$@" > "$tmp_dir/$name.yaml"
}

assert_render_fails() {
  local name=$1 expected=$2
  shift 2
  if helm template "$name" "$chart_dir" "$@" >"$tmp_dir/$name.out" 2>"$tmp_dir/$name.err"; then
    fail "$name unexpectedly rendered"
  fi
  assert_contains "$tmp_dir/$name.err" "$expected"
}

render direct "$fixtures/direct-export-values.yaml"
assert_contains "$tmp_dir/direct.yaml" 'value: "https://telemetry.example.invalid/v1/metrics"'
assert_not_contains "$tmp_dir/direct.yaml" 'name: telemetry-sidecar'
assert_not_contains "$tmp_dir/direct.yaml" 'redaction-rules'
assert_not_contains "$tmp_dir/direct.yaml" 'REDACTION_RULES_FILE'
assert_connector_image "$tmp_dir/direct.yaml" traversalext/traversal-connector:dev
assert_not_contains "$tmp_dir/direct.yaml" 'TRAVERSAL_CONTROLLER_CONNECT_TO'
assert_not_contains "$tmp_dir/direct.yaml" 'OTEL_EXPORTER_OTLP_CONNECT_TO'

render direct-connect-to "$fixtures/direct-export-values.yaml" \
  --set-string controllerConnectTo=edge-istio.traversal-gateways.svc.cluster.local:443 \
  --set-string otel.connectTo=telemetry-istio.traversal-gateways.svc.cluster.local:443
assert_contains "$tmp_dir/direct-connect-to.yaml" 'name: TRAVERSAL_CONTROLLER_CONNECT_TO'
assert_contains "$tmp_dir/direct-connect-to.yaml" 'value: "edge-istio.traversal-gateways.svc.cluster.local:443"'
assert_contains "$tmp_dir/direct-connect-to.yaml" 'name: OTEL_EXPORTER_OTLP_CONNECT_TO'

render override "$fixtures/direct-export-values.yaml" --set-string image.tag=v9.8.7
assert_connector_image "$tmp_dir/override.yaml" traversalext/traversal-connector:v9.8.7

render null-digest "$fixtures/direct-export-values.yaml" --set image.digest=null
assert_connector_image "$tmp_dir/null-digest.yaml" traversalext/traversal-connector:dev

render upstream-inline "$fixtures/direct-export-values.yaml" --set-string upstreamTLS.caPEM=synthetic-upstream-ca
assert_contains "$tmp_dir/upstream-inline.yaml" $'  name: upstream-inline-traversal-connector-upstream-tls\n'
assert_contains "$tmp_dir/upstream-inline.yaml" '  ca.crt: c3ludGhldGljLXVwc3RyZWFtLWNh'
assert_contains "$tmp_dir/upstream-inline.yaml" $'            - name: UPSTREAM_TLS_VERIFY\n              value: "true"'
assert_contains "$tmp_dir/upstream-inline.yaml" $'            - name: UPSTREAM_TLS_CA_FILE\n              value: "/etc/traversal-tls/upstream/ca.crt"'
assert_contains "$tmp_dir/upstream-inline.yaml" $'            - name: upstream-tls\n              mountPath: /etc/traversal-tls/upstream\n              readOnly: true'
assert_contains "$tmp_dir/upstream-inline.yaml" $'        - name: upstream-tls\n          secret:\n            secretName: "upstream-inline-traversal-connector-upstream-tls"\n            defaultMode: 0440\n            items:\n              - key: ca.crt\n                path: ca.crt'
assert_not_contains "$tmp_dir/upstream-inline.yaml" 'UPSTREAM_TLS_CA_BASE64'

render upstream-existing "$fixtures/direct-export-values.yaml" --set-string upstreamTLS.existingSecret=supplied-upstream-ca --set upstreamTLS.verify=false
assert_contains "$tmp_dir/upstream-existing.yaml" $'            - name: UPSTREAM_TLS_VERIFY\n              value: "false"'
assert_contains "$tmp_dir/upstream-existing.yaml" $'            - name: UPSTREAM_TLS_CA_FILE\n              value: "/etc/traversal-tls/upstream/ca.crt"'
assert_contains "$tmp_dir/upstream-existing.yaml" $'            secretName: "supplied-upstream-ca"'
assert_not_contains "$tmp_dir/upstream-existing.yaml" 'UPSTREAM_TLS_CA_BASE64'
assert_not_contains "$tmp_dir/upstream-existing.yaml" 'name: upstream-existing-traversal-connector-upstream-tls'

render upstream-file "$fixtures/direct-export-values.yaml" --set-string upstreamTLS.caFile=/vault/secrets/upstream-ca.crt
assert_contains "$tmp_dir/upstream-file.yaml" $'            - name: UPSTREAM_TLS_CA_FILE\n              value: "/vault/secrets/upstream-ca.crt"'
assert_not_contains "$tmp_dir/upstream-file.yaml" 'UPSTREAM_TLS_CA_BASE64'
assert_not_contains "$tmp_dir/upstream-file.yaml" 'name: upstream-file-traversal-connector-upstream-tls'
assert_not_contains "$tmp_dir/upstream-file.yaml" 'name: upstream-tls'
assert_not_contains "$tmp_dir/direct.yaml" 'UPSTREAM_TLS_CA_FILE'
assert_not_contains "$tmp_dir/direct.yaml" 'UPSTREAM_TLS_CERT_FILE'
assert_not_contains "$tmp_dir/direct.yaml" 'UPSTREAM_TLS_KEY_FILE'
assert_not_contains "$tmp_dir/direct.yaml" 'name: upstream-client-tls'

render upstream-client-inline "$fixtures/direct-export-values.yaml" \
  --set-string upstreamTLS.certPEM=synthetic-upstream-cert \
  --set-string upstreamTLS.keyPEM=synthetic-upstream-key
assert_contains "$tmp_dir/upstream-client-inline.yaml" $'  name: upstream-client-inline-traversal-connector-upstream-client-tls\n'
assert_contains "$tmp_dir/upstream-client-inline.yaml" '  tls.crt: c3ludGhldGljLXVwc3RyZWFtLWNlcnQ='
assert_contains "$tmp_dir/upstream-client-inline.yaml" '  tls.key: c3ludGhldGljLXVwc3RyZWFtLWtleQ=='
assert_contains "$tmp_dir/upstream-client-inline.yaml" 'checksum/upstream-client-tls:'
assert_contains "$tmp_dir/upstream-client-inline.yaml" $'            - name: UPSTREAM_TLS_CERT_FILE\n              value: "/etc/traversal-tls/upstream-client/tls.crt"'
assert_contains "$tmp_dir/upstream-client-inline.yaml" $'            - name: UPSTREAM_TLS_KEY_FILE\n              value: "/etc/traversal-tls/upstream-client/tls.key"'
assert_contains "$tmp_dir/upstream-client-inline.yaml" $'            - name: upstream-client-tls\n              mountPath: /etc/traversal-tls/upstream-client\n              readOnly: true'
assert_contains "$tmp_dir/upstream-client-inline.yaml" $'        - name: upstream-client-tls\n          secret:\n            secretName: "upstream-client-inline-traversal-connector-upstream-client-tls"\n            defaultMode: 0440\n            items:\n              - key: tls.crt\n                path: tls.crt\n              - key: tls.key\n                path: tls.key'

render upstream-client-inline-two "$fixtures/direct-export-values.yaml" \
  --set-string upstreamTLS.certPEM=synthetic-upstream-cert-two \
  --set-string upstreamTLS.keyPEM=synthetic-upstream-key
c1=$(grep 'checksum/upstream-client-tls:' "$tmp_dir/upstream-client-inline.yaml")
c2=$(grep 'checksum/upstream-client-tls:' "$tmp_dir/upstream-client-inline-two.yaml")
[[ "$c1" != "$c2" ]] || fail "checksum/upstream-client-tls did not change when inline client cert changed"

render upstream-client-secret "$fixtures/direct-export-values.yaml" \
  --set-string upstreamTLS.existingSecret=supplied-upstream-ca \
  --set-string upstreamTLS.clientCertSecret=supplied-upstream-client
assert_contains "$tmp_dir/upstream-client-secret.yaml" $'            - name: UPSTREAM_TLS_CA_FILE\n              value: "/etc/traversal-tls/upstream/ca.crt"'
assert_contains "$tmp_dir/upstream-client-secret.yaml" $'            - name: UPSTREAM_TLS_CERT_FILE\n              value: "/etc/traversal-tls/upstream-client/tls.crt"'
assert_contains "$tmp_dir/upstream-client-secret.yaml" $'            - name: UPSTREAM_TLS_KEY_FILE\n              value: "/etc/traversal-tls/upstream-client/tls.key"'
assert_contains "$tmp_dir/upstream-client-secret.yaml" $'            secretName: "supplied-upstream-ca"'
assert_contains "$tmp_dir/upstream-client-secret.yaml" $'            secretName: "supplied-upstream-client"'
assert_not_contains "$tmp_dir/upstream-client-secret.yaml" 'checksum/upstream-client-tls:'
assert_not_contains "$tmp_dir/upstream-client-secret.yaml" 'name: upstream-client-secret-traversal-connector-upstream-client-tls'

render upstream-client-files "$fixtures/direct-export-values.yaml" \
  --set-string upstreamTLS.certFile=/vault/secrets/upstream.crt \
  --set-string upstreamTLS.keyFile=/vault/secrets/upstream.key
assert_contains "$tmp_dir/upstream-client-files.yaml" $'            - name: UPSTREAM_TLS_CERT_FILE\n              value: "/vault/secrets/upstream.crt"'
assert_contains "$tmp_dir/upstream-client-files.yaml" $'            - name: UPSTREAM_TLS_KEY_FILE\n              value: "/vault/secrets/upstream.key"'
assert_not_contains "$tmp_dir/upstream-client-files.yaml" 'name: upstream-client-tls'
assert_not_contains "$tmp_dir/upstream-client-files.yaml" 'name: upstream-client-files-traversal-connector-upstream-client-tls'

render sidecar "$fixtures/sidecar-values.yaml"
assert_contains "$tmp_dir/sidecar.yaml" 'name: telemetry-sidecar'
assert_contains "$tmp_dir/sidecar.yaml" 'name: sidecar-traversal-connector-telemetry-sidecar'
assert_contains "$tmp_dir/sidecar.yaml" 'name: ci-controller-tls'
assert_contains "$tmp_dir/sidecar.yaml" 'value: "http://127.0.0.1:4318/v1/metrics"'
sidecar_env() {
  awk -v want="$2" '$0 ~ "- name: " want "$" { getline; sub(/.*value: /, ""); print; exit }' "$1"
}
# The sidecar has probes on Alloy's own health endpoints, as policies such as
# Kyverno's require-pod-probes ask of every container.
assert_contains "$tmp_dir/sidecar.yaml" "GET /-/healthy HTTP/1.0"
assert_contains "$tmp_dir/sidecar.yaml" "GET /-/ready HTTP/1.0"
# From Kubernetes 1.29 the sidecar is a native sidecar, so it outlives the
# connector's drain; older clusters run it as a regular container.
render sidecar-native "$fixtures/sidecar-values.yaml" --kube-version 1.29.0
assert_contains "$tmp_dir/sidecar-native.yaml" $'      initContainers:\n        - name: telemetry-sidecar\n          restartPolicy: Always\n'
render sidecar-regular "$fixtures/sidecar-values.yaml" --kube-version 1.28.0
assert_contains "$tmp_dir/sidecar-regular.yaml" $'        - name: telemetry-sidecar\n          image: '
assert_not_contains "$tmp_dir/sidecar-regular.yaml" 'initContainers'
assert_not_contains "$tmp_dir/sidecar-regular.yaml" 'restartPolicy'

# The sidecar egresses over the transport otel.protocol selects for the
# connector, to the endpoints the connector would export to directly. The
# default, http/json, is OTLP/HTTP: protobuf bodies and a URL per signal.
assert_contains "$tmp_dir/sidecar.yaml" 'otelcol.exporter.otlphttp "telemetry" {'
assert_contains "$tmp_dir/sidecar.yaml" 'encoding         = "proto"'
assert_contains "$tmp_dir/sidecar.yaml" 'traces  = [otelcol.exporter.otlphttp.telemetry.input]'
assert_contains "$tmp_dir/sidecar.yaml" 'headers  = { "Host" = sys.env("OTLP_EGRESS_AUTHORITY") }'
assert_not_contains "$tmp_dir/sidecar.yaml" 'otelcol.exporter.otlp "telemetry"'
assert_not_contains "$tmp_dir/sidecar.yaml" 'otelcol.exporter.otlp.telemetry'
[[ "$(sidecar_env "$tmp_dir/sidecar.yaml" OTLP_EGRESS_ENDPOINT)" == '"https://telemetry.example.invalid"' ]] ||
  fail "OTLP/HTTP OTLP_EGRESS_ENDPOINT is not the base URL"
[[ "$(sidecar_env "$tmp_dir/sidecar.yaml" OTLP_EGRESS_AUTHORITY)" == '"telemetry.example.invalid"' ]] ||
  fail "OTLP/HTTP Host is not the logical authority"
[[ "$(sidecar_env "$tmp_dir/sidecar.yaml" OTLP_EGRESS_SERVER_NAME)" == '"telemetry.example.invalid"' ]] ||
  fail "OTLP_EGRESS_SERVER_NAME is not the bare host"
for signal in metrics traces logs; do
  name="OTLP_EGRESS_$(printf '%s' "$signal" | tr '[:lower:]' '[:upper:]')_ENDPOINT"
  [[ "$(sidecar_env "$tmp_dir/sidecar.yaml" "$name")" == "\"https://telemetry.example.invalid/v1/$signal\"" ]] ||
    fail "$name is not the configured OTLP/HTTP endpoint"
done

digest=sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
repository=registry.example.invalid:5000/test/connector
tag=v9.8.7
image_overrides=(--set-string "image.repository=$repository" --set-string "image.tag=$tag"
  --set-string image.pullPolicy=Always --set-string 'image.pullSecrets[0].name=ci-pull')
printf 'image:\n  digest: "%s"\n' "$digest" > "$tmp_dir/pin-values.yaml"
render pinned "$fixtures/sidecar-values.yaml" "${image_overrides[@]}" \
  -f "$tmp_dir/pin-values.yaml" --set-string image.digest=
assert_connector_image "$tmp_dir/pinned.yaml" "$repository:$tag"
assert_contains "$tmp_dir/pinned.yaml" 'imagePullPolicy: Always'
assert_contains "$tmp_dir/pinned.yaml" 'name: ci-pull'
# Pinning must change only the connector image, including with pull overrides and sidecar enabled.
awk -v tagged="          image: \"$repository:$tag\"" -v pinned="          image: \"$repository:$tag@$digest\"" \
  '$0 == tagged { $0 = pinned } { print }' "$tmp_dir/pinned.yaml" > "$tmp_dir/pinned-expected.yaml"
render pinned "$fixtures/sidecar-values.yaml" "${image_overrides[@]}" -f "$tmp_dir/pin-values.yaml"
assert_connector_image "$tmp_dir/pinned.yaml" "$repository:$tag@$digest"
[[ "$(sidecar_env "$tmp_dir/pinned.yaml" SERVICE_VERSION)" == "\"$tag\"" ]] ||
  fail "SERVICE_VERSION must remain the explicit tag with a pinned image"
diff -u "$tmp_dir/pinned-expected.yaml" "$tmp_dir/pinned.yaml" ||
  fail "pinning the connector image changed other fields"

render pin-ipv6 "$fixtures/direct-export-values.yaml" --set-string 'image.repository=[2001:db8::1]:5000/test/connector' \
  --set-string "image.digest=$digest"
assert_connector_image "$tmp_dir/pin-ipv6.yaml" "[2001:db8::1]:5000/test/connector:dev@$digest"

for invalid in '' "$repository:$tag" "$repository@$digest" "$repository:$tag@$digest" \
  "https://$repository" 'registry.example.invalid:port/test/connector' 'registry.example.invalid:5000' \
  'test//connector' 'test/Connector' " $repository" "$repository "; do
  assert_render_fails invalid-image-repository 'image.repository must be an image repository name' \
    -f "$fixtures/direct-export-values.yaml" --set-string "image.repository=$invalid" --set-string "image.digest=$digest"
done
assert_render_fails non-string-image-repository 'image.repository must be an image repository name' \
  -f "$fixtures/direct-export-values.yaml" --set image.repository=true --set-string "image.digest=$digest"
assert_render_fails invalid-pinned-tag 'must be a plain image tag when image.digest is set' \
  -f "$fixtures/direct-export-values.yaml" --set-string "image.tag=$tag@$digest" --set-string "image.digest=$digest"
render legacy-pin "$fixtures/direct-export-values.yaml" --set-string "image.tag=$tag@$digest"
assert_connector_image "$tmp_dir/legacy-pin.yaml" "traversalext/traversal-connector:$tag@$digest"

for invalid in "${digest#sha256:}" "${digest%?}" "${digest}0" "${digest%?}g" "${digest%?}F" \
  "sha512:${digest#sha256:}" "$repository@$digest" " $digest" "$digest " "$digest"$'\n'; do
  assert_render_fails invalid-image-digest 'image.digest must be empty or a SHA-256 digest' \
    -f "$fixtures/direct-export-values.yaml" --set-string "image.digest=$invalid"
done
assert_render_fails boolean-image-digest 'image.digest must be empty or a SHA-256 digest' \
  -f "$fixtures/direct-export-values.yaml" --set image.digest=false

# With otel.connectTo, OTLP/HTTP dials that address at each endpoint's path,
# while Host keeps the logical authority and SNI the logical host.
render sidecar-connect-to "$fixtures/sidecar-values.yaml" \
  --set-string otel.metricsEndpoint=https://telemetry.example.invalid:8443/ingest/v1/metrics \
  --set-string otel.tracesEndpoint=https://telemetry.example.invalid:8443/ingest/v1/traces \
  --set-string otel.logsEndpoint=https://telemetry.example.invalid:8443/ingest/v1/logs \
  --set-string otel.connectTo=gateway.example.invalid:443
assert_not_contains "$tmp_dir/sidecar-connect-to.yaml" 'OTEL_EXPORTER_OTLP_CONNECT_TO'
[[ "$(sidecar_env "$tmp_dir/sidecar-connect-to.yaml" OTLP_EGRESS_ENDPOINT)" == '"https://gateway.example.invalid:443"' ]] ||
  fail "otel.connectTo is not the OTLP/HTTP base URL"
[[ "$(sidecar_env "$tmp_dir/sidecar-connect-to.yaml" OTLP_EGRESS_METRICS_ENDPOINT)" == '"https://gateway.example.invalid:443/ingest/v1/metrics"' ]] ||
  fail "OTLP/HTTP metrics URL does not dial otel.connectTo at the logical path"
[[ "$(sidecar_env "$tmp_dir/sidecar-connect-to.yaml" OTLP_EGRESS_AUTHORITY)" == '"telemetry.example.invalid:8443"' ]] ||
  fail "OTLP/HTTP Host is not the logical authority"
[[ "$(sidecar_env "$tmp_dir/sidecar-connect-to.yaml" OTLP_EGRESS_SERVER_NAME)" == '"telemetry.example.invalid"' ]] ||
  fail "OTLP/HTTP TLS server name is not the logical host"

# grpc selects OTLP/gRPC, which dials a host:port. Its :authority is the bare
# host, equal to its TLS server name: grpc-go refuses to start an exporter
# whose two differ, as host:port did.
grpc=(--set-string otel.protocol=grpc
  --set-string otel.metricsEndpoint=https://telemetry.example.invalid:4317
  --set-string otel.tracesEndpoint=https://telemetry.example.invalid:4317
  --set-string otel.logsEndpoint=https://telemetry.example.invalid:4317)
render sidecar-grpc "$fixtures/sidecar-values.yaml" "${grpc[@]}"
assert_contains "$tmp_dir/sidecar-grpc.yaml" 'otelcol.exporter.otlp "telemetry" {'
assert_not_contains "$tmp_dir/sidecar-grpc.yaml" 'otlphttp'
assert_not_contains "$tmp_dir/sidecar-grpc.yaml" 'OTLP_EGRESS_TRACES_ENDPOINT'
[[ "$(sidecar_env "$tmp_dir/sidecar-grpc.yaml" OTLP_EGRESS_AUTHORITY)" == '"telemetry.example.invalid"' ]] ||
  fail "OTLP_EGRESS_AUTHORITY is not the bare host"
[[ "$(sidecar_env "$tmp_dir/sidecar-grpc.yaml" OTLP_EGRESS_SERVER_NAME)" == '"telemetry.example.invalid"' ]] ||
  fail "OTLP_EGRESS_SERVER_NAME is not the bare host"
[[ "$(sidecar_env "$tmp_dir/sidecar-grpc.yaml" OTLP_EGRESS_ENDPOINT)" == '"telemetry.example.invalid:4317"' ]] ||
  fail "OTLP_EGRESS_ENDPOINT is not host:port"

render sidecar-grpc-connect-to "$fixtures/sidecar-values.yaml" "${grpc[@]}" \
  --set-string otel.connectTo=telemetry-istio.traversal-gateways.svc.cluster.local:443
assert_not_contains "$tmp_dir/sidecar-grpc-connect-to.yaml" 'OTEL_EXPORTER_OTLP_CONNECT_TO'
assert_contains "$tmp_dir/sidecar-grpc-connect-to.yaml" 'value: "telemetry-istio.traversal-gateways.svc.cluster.local:443"'
[[ "$(sidecar_env "$tmp_dir/sidecar-grpc-connect-to.yaml" OTLP_EGRESS_ENDPOINT)" == '"telemetry-istio.traversal-gateways.svc.cluster.local:443"' ]] ||
  fail "otel.connectTo is not the sidecar's dial target"
[[ "$(sidecar_env "$tmp_dir/sidecar-grpc-connect-to.yaml" OTLP_EGRESS_AUTHORITY)" == '"telemetry.example.invalid"' ]] ||
  fail "OTLP_EGRESS_AUTHORITY is not the bare logical host with otel.connectTo"
assert_contains "$tmp_dir/sidecar-grpc-connect-to.yaml" 'authority = sys.env("OTLP_EGRESS_AUTHORITY")'
assert_contains "$tmp_dir/sidecar-grpc-connect-to.yaml" 'server_name = sys.env("OTLP_EGRESS_SERVER_NAME")'
assert_contains "$tmp_dir/sidecar-grpc-connect-to.yaml" 'include_system_ca_certs_pool = true'

# http/protobuf exports over gRPC in the connector, so it does in the sidecar.
default_endpoints=(--set-string otel.metricsEndpoint= --set-string otel.tracesEndpoint= --set-string otel.logsEndpoint=)
render sidecar-http-protobuf "$fixtures/sidecar-values.yaml" "${default_endpoints[@]}" --set-string otel.protocol=http/protobuf
assert_contains "$tmp_dir/sidecar-http-protobuf.yaml" 'otelcol.exporter.otlp "telemetry" {'
[[ "$(sidecar_env "$tmp_dir/sidecar-http-protobuf.yaml" OTLP_EGRESS_ENDPOINT)" == '"telemetry.traversal.com:4317"' ]] ||
  fail "http/protobuf sidecar egress is not the default gRPC endpoint"

# Direct export defaults to the same endpoint shapes.
for case in grpc:https://telemetry.traversal.com:4317 http/protobuf:https://telemetry.traversal.com:4317 \
  http/json:https://telemetry.traversal.com/v1/metrics :https://telemetry.traversal.com/v1/metrics; do
  protocol=${case%%:*}
  render direct-default "$fixtures/direct-export-values.yaml" "${default_endpoints[@]}" --set-string "otel.protocol=$protocol"
  assert_contains "$tmp_dir/direct-default.yaml" $'            - name: OTEL_EXPORTER_OTLP_METRICS_ENDPOINT\n              value: "'"${case#*:}"'"'
done
assert_not_contains "$tmp_dir/direct-default.yaml" 'OTEL_EXPORTER_OTLP_PROTOCOL'

# The chart's protocol is http/json: both modes export over OTLP/HTTP to the
# hosted ingest's per-signal paths.
render default-protocol "$fixtures/direct-export-values.yaml" "${default_endpoints[@]}"
assert_contains "$tmp_dir/default-protocol.yaml" $'            - name: OTEL_EXPORTER_OTLP_PROTOCOL\n              value: "http/json"'
assert_contains "$tmp_dir/default-protocol.yaml" $'            - name: OTEL_EXPORTER_OTLP_LOGS_ENDPOINT\n              value: "https://telemetry.traversal.com/v1/logs"'
render default-protocol-sidecar "$fixtures/sidecar-values.yaml" "${default_endpoints[@]}"
[[ "$(sidecar_env "$tmp_dir/default-protocol-sidecar.yaml" OTLP_EGRESS_ENDPOINT)" == '"https://telemetry.traversal.com"' ]] ||
  fail "the default sidecar egress is not the hosted ingest's base URL"
for signal in metrics traces logs; do
  name="OTLP_EGRESS_$(printf '%s' "$signal" | tr '[:lower:]' '[:upper:]')_ENDPOINT"
  [[ "$(sidecar_env "$tmp_dir/default-protocol-sidecar.yaml" "$name")" == "\"https://telemetry.traversal.com/v1/$signal\"" ]] ||
    fail "$name is not the hosted OTLP/HTTP endpoint"
done

render disabled "$fixtures/telemetry-disabled-values.yaml"
assert_contains "$tmp_dir/disabled.yaml" 'name: TRAVERSAL_DISABLE_TELEMETRY'
assert_contains "$tmp_dir/disabled.yaml" 'value: "true"'
assert_not_contains "$tmp_dir/disabled.yaml" 'OTEL_EXPORTER_OTLP_METRICS_ENDPOINT'
assert_not_contains "$tmp_dir/disabled.yaml" 'name: telemetry-sidecar'
render disabled-ignored-connect-to "$fixtures/telemetry-disabled-values.yaml" \
  --set-string otel.connectTo=not-an-address
assert_not_contains "$tmp_dir/disabled-ignored-connect-to.yaml" 'OTEL_EXPORTER_OTLP_CONNECT_TO'

# The fixtures' synthetic capability trust, for scenarios built without them.
trust=(--set-string pipes.capabilityIssuer=traversal-raw-tunnel/ci --set-string "pipes.capabilityKeys=$(awk '$1 == "capabilityKeys:" { print $2 }' "$fixtures/direct-export-values.yaml")")
common=(--set envName=ci --set controllerURL=https://controller.example.invalid --set connectorID=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee --set-string controllerTLS.existingSecret=ci-controller-tls --set otel.sidecar.enabled=false "${trust[@]}")
render tls-one "$fixtures/direct-export-values.yaml" --set-string controllerTLS.existingSecret= \
  --set-string controllerTLS.certPEM=certificate-one \
  --set-string controllerTLS.keyPEM=private-key \
  --set-string podAnnotations.example\\.com/owner=ci
render tls-two "$fixtures/direct-export-values.yaml" --set-string controllerTLS.existingSecret= \
  --set-string controllerTLS.certPEM=certificate-two \
  --set-string controllerTLS.keyPEM=private-key
checksum_one=$(grep 'checksum/controller-tls:' "$tmp_dir/tls-one.yaml")
checksum_two=$(grep 'checksum/controller-tls:' "$tmp_dir/tls-two.yaml")
[[ "$checksum_one" != "$checksum_two" ]] || fail "controller TLS certificate change did not change the pod-template checksum"
assert_contains "$tmp_dir/tls-one.yaml" 'example.com/owner: ci'
assert_not_contains "$tmp_dir/direct.yaml" 'checksum/controller-tls:'

assert_render_fails missing-env 'envName is required' "${common[@]}" --set envName=
assert_render_fails missing-controller 'controllerURL is required' "${common[@]}" --set controllerURL=
assert_render_fails missing-id 'connectorID is required' "${common[@]}" --set connectorID=
# A 0.9.x values file upgraded to 0.10.x fails at render, not as a crash-looping
# rollout: 0.10.x needs a lower-case UUID connectorID and controllerTLS.
for id in ci AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE aaaaaaaabbbbccccddddeeeeeeeeeeee \
  ' aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee' '{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}'; do
  assert_render_fails non-uuid-id 'connectorID must be the lower-case UUID' "${common[@]}" --set-string "connectorID=$id"
done
assert_render_fails no-controller-tls 'controllerTLS is required' "${common[@]}" --set-string controllerTLS.existingSecret=
assert_render_fails empty-controller-tls 'controllerTLS is required' "${common[@]}" --set-string controllerTLS.existingSecret= \
  --set-string controllerTLS.certPEM= --set-string controllerTLS.keyPEM= --set-string controllerTLS.caPEM=
assert_render_fails controller-ca-only 'controllerTLS is required' "${common[@]}" --set-string controllerTLS.existingSecret= \
  --set-string controllerTLS.caPEM=ca
assert_render_fails controller-cert-only 'controllerTLS is required' "${common[@]}" --set-string controllerTLS.existingSecret= \
  --set-string controllerTLS.certPEM=certificate
render controller-tls-inline "$fixtures/direct-export-values.yaml" --set-string controllerTLS.existingSecret= \
  --set-string controllerTLS.certPEM=certificate --set-string controllerTLS.keyPEM=private-key
assert_contains "$tmp_dir/controller-tls-inline.yaml" 'name: controller-tls-inline-traversal-connector-controller-tls'
# Controller mTLS material is mounted from its Secret, never passed through env.
assert_contains "$tmp_dir/direct.yaml" $'            - name: TLS_DIR\n              value: "/etc/traversal-tls/controller"'
assert_contains "$tmp_dir/direct.yaml" $'            - name: controller-tls\n              mountPath: /etc/traversal-tls/controller\n              readOnly: true'
assert_contains "$tmp_dir/direct.yaml" $'        - name: controller-tls\n          secret:\n            secretName: "ci-controller-tls"\n            defaultMode: 0440\n            optional: true\n            items:\n              - key: tls.crt\n                path: tls.crt\n              - key: tls.key\n                path: tls.key\n              - key: ca.crt\n                path: ca.crt'
assert_contains "$tmp_dir/upstream-existing.yaml" $'            secretName: "supplied-upstream-ca"\n            defaultMode: 0440\n            items:'
# Only the public CA stays in the sidecar's env, and a Secret without it still starts.
assert_contains "$tmp_dir/sidecar.yaml" $'            - name: OTLP_TLS_CA_PEM\n              valueFrom:\n                secretKeyRef:\n                  name: ci-controller-tls\n                  key: ca.crt\n                  optional: true'
# The mounts are 0440, readable only through the pod's fsGroup.
assert_render_fails no-fsgroup 'podSecurityContext.fsGroup is required' "${common[@]}" --set podSecurityContext.fsGroup=null
render fsgroup-other "$fixtures/direct-export-values.yaml" --set podSecurityContext.fsGroup=10001
assert_contains "$tmp_dir/fsgroup-other.yaml" 'fsGroup: 10001'
# Images before v0.10.3 do not read TLS_DIR; non-release tags are not checked.
assert_render_fails old-image 'needs connector v0.10.3 or later' "${common[@]}" --set-string image.tag=v0.10.2
assert_render_fails old-image-with-digest 'needs connector v0.10.3 or later' "${common[@]}" \
  --set-string image.tag=v0.10.2 --set-string "image.digest=$digest"
for tag in v0.10.3 0.10.3 v0.11.0 sha-0123456789abcdef prerelease-0123456789ab dev; do
  render "image-$tag" "$fixtures/direct-export-values.yaml" --set-string "image.tag=$tag"
done
# Only a pinned image.tag is checked: the default appVersion is the image released
# with this chart, so a chart packaged at any version (CI packages v0.0.0) renders.
appversion_dir="$tmp_dir/appversion-chart"
cp -R "$chart_dir" "$appversion_dir"
sed -i.bak 's/^appVersion: .*/appVersion: v0.0.0/' "$appversion_dir/Chart.yaml"
helm template appversion "$appversion_dir" -f "$fixtures/direct-export-values.yaml" >"$tmp_dir/appversion.yaml" ||
  fail "appversion: a chart whose appVersion is v0.0.0 must render with the default image.tag"
assert_connector_image "$tmp_dir/appversion.yaml" traversalext/traversal-connector:v0.0.0
helm template appversion "$appversion_dir" -f "$fixtures/sidecar-values.yaml" \
  --set-string "image.digest=$digest" > "$tmp_dir/appversion-digest.yaml"
assert_connector_image "$tmp_dir/appversion-digest.yaml" "traversalext/traversal-connector:v0.0.0@$digest"
[[ "$(sidecar_env "$tmp_dir/appversion-digest.yaml" SERVICE_VERSION)" == '"v0.0.0"' ]] ||
  fail "SERVICE_VERSION must fall back to the chart appVersion with a pinned image"
# A base64-encoded inline PEM reaches the Secret, and so both readers, decoded.
render tls-b64 "$fixtures/direct-export-values.yaml" --set-string controllerTLS.existingSecret= \
  --set-string "controllerTLS.certPEM=$(printf -- '-----BEGIN CERTIFICATE-----\nx\n' | base64)" \
  --set-string "controllerTLS.keyPEM=-----BEGIN PRIVATE KEY-----" \
  --set-string "upstreamTLS.caPEM=$(printf -- '-----BEGIN CERTIFICATE-----\ny\n' | base64)"
assert_contains "$tmp_dir/tls-b64.yaml" "tls.crt: $(printf -- '-----BEGIN CERTIFICATE-----\nx\n' | base64)"
assert_contains "$tmp_dir/tls-b64.yaml" "tls.key: $(printf -- '-----BEGIN PRIVATE KEY-----' | base64)"
assert_contains "$tmp_dir/tls-b64.yaml" "ca.crt: $(printf -- '-----BEGIN CERTIFICATE-----\ny\n' | base64)"
assert_contains "$tmp_dir/controller-tls-inline.yaml" $'            secretName: "controller-tls-inline-traversal-connector-controller-tls"'
assert_not_contains "$tmp_dir/direct.yaml" 'name: upstream-tls'
for scenario in direct sidecar disabled controller-tls-inline upstream-inline upstream-existing upstream-client-inline upstream-client-secret upstream-client-files; do
  for name in TLS_CERT_BASE64 TLS_KEY_BASE64 TLS_CA_BASE64 UPSTREAM_TLS_CA_BASE64 OTLP_TLS_CERT_PEM OTLP_TLS_KEY_PEM; do
    assert_not_contains "$tmp_dir/$scenario.yaml" "$name"
  done
  # No env var of any name is sourced from the private key.
  ! grep -B1 -E '^ +key: tls\.key$' "$tmp_dir/$scenario.yaml" | grep -q 'name: ' ||
    fail "$scenario: tls.key is referenced from a secretKeyRef"
done
# The sidecar reads the client cert and key from the same mount.
assert_contains "$tmp_dir/sidecar.yaml" $'          cert_file = "/etc/traversal-tls/controller/tls.crt"\n          key_file  = "/etc/traversal-tls/controller/tls.key"'
actual=$(grep -Fc 'mountPath: /etc/traversal-tls/controller' "$tmp_dir/sidecar.yaml")
[[ "$actual" == 2 ]] || fail "sidecar: expected the controller TLS mount in both containers, got $actual"
assert_render_fails non-boolean 'disableTelemetry must be a boolean' "${common[@]}" --set-string disableTelemetry=false
assert_render_fails sidecar-no-tls 'otel.sidecar.enabled requires controllerTLS' -f "$fixtures/sidecar-values.yaml" --set controllerTLS.existingSecret=
assert_render_fails divergent-sidecar 'requires a single OTLP egress host' -f "$fixtures/sidecar-values.yaml" --set otel.logsEndpoint=https://logs.example.invalid/v1/logs
# Over gRPC, a path is refused on the logical endpoint, with or without
# otel.connectTo.
assert_render_fails sidecar-grpc-path 'otel.logsEndpoint must be an https://host:port URL with no path' \
  -f "$fixtures/sidecar-values.yaml" "${grpc[@]}" --set-string otel.logsEndpoint=https://telemetry.example.invalid:4317/v1/logs \
  --set-string otel.connectTo=gateway.example.invalid:443
# OTLP/HTTP posts to the URL as given, so an endpoint without a path is refused
# in both modes rather than posting to "/".
assert_render_fails sidecar-http-pathless 'otel.logsEndpoint needs a path' \
  -f "$fixtures/sidecar-values.yaml" --set-string otel.logsEndpoint=https://telemetry.example.invalid
assert_render_fails direct-http-pathless 'otel.logsEndpoint needs a path' \
  "${common[@]}" --set-string otel.protocol=http/json --set-string otel.logsEndpoint=https://telemetry.example.invalid:4318
# Values that set gRPC endpoints but rely on the chart's protocol, as gRPC
# once was, are refused with the fix rather than posting to "/".
assert_render_fails grpc-endpoints-default-protocol 'For a host:port endpoint, set otel.protocol to grpc' \
  "${common[@]}" --set-string otel.metricsEndpoint=https://collector.example.invalid:4317 \
  --set-string otel.tracesEndpoint=https://collector.example.invalid:4317 \
  --set-string otel.logsEndpoint=https://collector.example.invalid:4317
assert_render_fails invalid-endpoint 'must be an https:// URL' "${common[@]}" --set otel.logsEndpoint=not-a-url
assert_render_fails insecure-endpoint 'must be an https:// URL' "${common[@]}" --set otel.logsEndpoint=http://telemetry.example.invalid:4317
assert_render_fails missing-endpoint-host 'must be an https:// URL' "${common[@]}" --set-string otel.logsEndpoint=https://:4317
assert_render_fails nonnumeric-endpoint-port 'must be an https:// URL' "${common[@]}" --set-string otel.logsEndpoint=https://telemetry.example.invalid:not-a-port
assert_render_fails zero-endpoint-port 'port must be from 1 to 65535' "${common[@]}" --set-string otel.logsEndpoint=https://telemetry.example.invalid:0
assert_render_fails oversized-endpoint-port 'port must be from 1 to 65535' "${common[@]}" --set-string otel.logsEndpoint=https://telemetry.example.invalid:65536
assert_render_fails invalid-controller-connect-to 'controllerConnectTo must be a host:port' "${common[@]}" --set-string controllerConnectTo=https://route.internal:443
assert_render_fails invalid-otel-connect-to 'otel.connectTo port must be from 1 to 65535' "${common[@]}" --set-string otel.connectTo=route.internal:0
# 0.10.x cannot run tunnels through a forward proxy: refused at render, not
# at startup mid-rollout.
# proxyURL reaches the connector, which sends its tunnels through it.
render proxied "$fixtures/direct-export-values.yaml" --set-string proxyURL=http://proxy.internal:3128
assert_contains "$tmp_dir/proxied.yaml" 'name: EGRESS_PROXY_URL'
assert_contains "$tmp_dir/proxied.yaml" 'value: "http://proxy.internal:3128"'
assert_render_fails proxy-https 'proxyURL must be an http:// URL' "${common[@]}" --set-string proxyURL=https://proxy.internal:3128
assert_render_fails proxy-tunnels-connect-to 'proxyURL cannot be combined with pipes.tunnelsConnectTo' \
  "${common[@]}" --set-string proxyURL=http://proxy.internal:3128 --set-string pipes.tunnelsConnectTo=10.0.0.1:443

assert_render_fails upstream-file-and-pem 'upstreamTLS.caFile cannot be combined' "${common[@]}" --set-string upstreamTLS.caFile=/ca.crt --set-string upstreamTLS.caPEM=pem
assert_render_fails upstream-file-and-secret 'upstreamTLS.caFile cannot be combined' "${common[@]}" --set-string upstreamTLS.caFile=/ca.crt --set-string upstreamTLS.existingSecret=supplied-upstream-ca
assert_render_fails upstream-client-cert-only 'upstreamTLS.certPEM and upstreamTLS.keyPEM must both be set' "${common[@]}" --set-string upstreamTLS.certPEM=cert
assert_render_fails upstream-client-key-only 'upstreamTLS.certPEM and upstreamTLS.keyPEM must both be set' "${common[@]}" --set-string upstreamTLS.keyPEM=key
assert_render_fails upstream-client-certfile-only 'upstreamTLS.certFile and upstreamTLS.keyFile must both be set' "${common[@]}" --set-string upstreamTLS.certFile=/tls.crt
assert_render_fails upstream-client-keyfile-only 'upstreamTLS.certFile and upstreamTLS.keyFile must both be set' "${common[@]}" --set-string upstreamTLS.keyFile=/tls.key
assert_render_fails upstream-client-secret-and-pem 'upstreamTLS.clientCertSecret cannot be combined' "${common[@]}" --set-string upstreamTLS.clientCertSecret=supplied-client --set-string upstreamTLS.certPEM=cert --set-string upstreamTLS.keyPEM=key
assert_render_fails upstream-client-file-and-pem 'upstreamTLS.certFile and upstreamTLS.keyFile cannot be combined' "${common[@]}" --set-string upstreamTLS.certFile=/tls.crt --set-string upstreamTLS.keyFile=/tls.key --set-string upstreamTLS.certPEM=cert --set-string upstreamTLS.keyPEM=key
assert_render_fails upstream-client-file-and-secret 'upstreamTLS.certFile and upstreamTLS.keyFile cannot be combined' "${common[@]}" --set-string upstreamTLS.certFile=/tls.crt --set-string upstreamTLS.keyFile=/tls.key --set-string upstreamTLS.clientCertSecret=supplied-client

local_values=(-f "$fixtures/direct-export-values.yaml" --set redaction.enabled=true)
for source in rulesContent existingConfigMap existingSecret; do
  scenario="local-$(printf '%s' "$source" | tr '[:upper:]' '[:lower:]')"
  render "$scenario" "$fixtures/direct-export-values.yaml" \
    --set redaction.enabled=true \
    --set-string "redaction.$source=local-rules" --set-string redaction.reloadInterval=2s
  output="$tmp_dir/$scenario.yaml"
  assert_contains "$output" $'            - name: REDACTION_RULES_FILE\n              value: /etc/traversal/redaction-rules.toml'
  assert_contains "$output" $'            - name: REDACTION_RELOAD_INTERVAL\n              value: "2s"'
  assert_contains "$output" $'              mountPath: /etc/traversal\n              readOnly: true'
  assert_contains "$output" $'              - key: redaction-rules.toml\n                path: redaction-rules.toml'
  assert_not_contains "$output" 'subPath:'
  if [[ "$source" == rulesContent ]]; then
    assert_contains "$output" $'  redaction-rules.toml: |\n    local-rules'
  else
    assert_not_contains "$output" 'kind: ConfigMap'
  fi
done
assert_contains "$tmp_dir/local-existingconfigmap.yaml" $'          configMap:\n            name: "local-rules"'
assert_contains "$tmp_dir/local-existingsecret.yaml" $'          secret:\n            secretName: "local-rules"'
assert_contains "$tmp_dir/local-rulescontent.yaml" $'          configMap:\n            name: "local-rulescontent-traversal-connector-redaction-rules"'

# The connector's redaction concurrency: unset, its default; set, the setting.
assert_not_contains "$tmp_dir/direct.yaml" 'TRAVERSAL_REDACTION_MAX_CONCURRENT'
render redaction-concurrency "$fixtures/direct-export-values.yaml" --set redaction.maxConcurrent=3
assert_contains "$tmp_dir/redaction-concurrency.yaml" $'            - name: TRAVERSAL_REDACTION_MAX_CONCURRENT\n              value: "3"'

# The uncovered-stream cap: unset, the connector's 15 minutes; set, the setting.
assert_not_contains "$tmp_dir/direct.yaml" 'TRAVERSAL_UNCOVERED_STREAM_MAX_LIFETIME'
render stream-cap "$fixtures/direct-export-values.yaml" --set-string redaction.uncoveredStreamMaxLifetime=5m
assert_contains "$tmp_dir/stream-cap.yaml" $'            - name: TRAVERSAL_UNCOVERED_STREAM_MAX_LIFETIME\n              value: "5m"'

render local-legacy "$fixtures/direct-export-values.yaml" \
  --set-string redactionRules='rules=[]'
assert_contains "$tmp_dir/local-legacy.yaml" 'REDACTION_RULES_FILE'
assert_contains "$tmp_dir/local-legacy.yaml" $'  redaction-rules.toml: |\n    rules=[]'

assert_render_fails local-no-source 'requires exactly one source' "${local_values[@]}"
assert_render_fails local-non-boolean 'redaction.enabled must be a boolean' "${common[@]}" --set-string redaction.enabled=false
assert_render_fails local-disabled 'require redaction.enabled=true' \
  "${common[@]}" --set-string redaction.existingConfigMap=rules
assert_render_fails local-multiple-sources 'requires exactly one source' \
  "${local_values[@]}" --set-string redaction.rulesContent=rules --set-string redaction.existingSecret=rules

# Config overrides: on, the switch renders; off, it does not.
assert_not_contains "$tmp_dir/direct.yaml" 'TRAVERSAL_CONFIG'
render config-overrides "$fixtures/direct-export-values.yaml" --set configUpdates.enabled=true
assert_contains "$tmp_dir/config-overrides.yaml" $'            - name: TRAVERSAL_CONFIG_ENABLED\n              value: "true"'
assert_render_fails config-boolean 'configUpdates.enabled must be a boolean' "${common[@]}" --set-string configUpdates.enabled=false
# With local rules too, both render: an override of the rules replaces them.
render overrides-and-local "$fixtures/direct-export-values.yaml" --set configUpdates.enabled=true \
  --set redaction.enabled=true --set-string redaction.rulesContent=rules
assert_contains "$tmp_dir/overrides-and-local.yaml" 'name: TRAVERSAL_CONFIG_ENABLED'
assert_contains "$tmp_dir/overrides-and-local.yaml" 'name: REDACTION_RULES_FILE'

# Tunnels: each set pipes value becomes its setting; unset, none renders.
assert_not_contains "$tmp_dir/direct.yaml" 'TRAVERSAL_PIPES'
assert_not_contains "$tmp_dir/direct.yaml" 'MAX_TUNNELS_ALLOWED'
render raw "$fixtures/direct-export-values.yaml" \
  --set-string pipes.capabilityIssuer=traversal-raw-tunnel/ci \
  --set-string pipes.capabilityKeys=a2V5cw== \
  --set pipes.tunnelCount=4 --set pipes.egressProxyResolves=true \
  --set pipes.pipeMaxStreams=50 \
  --set-string 'pipes.forbiddenCIDRs=10.9.0.0/16\,fd00:1::/32'
for want in 'TRAVERSAL_CAPABILITY_ISSUER\n              value: "traversal-raw-tunnel/ci"' \
  'TRAVERSAL_CAPABILITY_KEYS\n              value: "a2V5cw=="' \
  'TRAVERSAL_TUNNELS_COUNT\n              value: "4"' \
  'TRAVERSAL_PIPES_MAX_STREAMS\n              value: "50"' \
  'TRAVERSAL_PIPES_EGRESS_PROXY_RESOLVES\n              value: "true"' \
  'TRAVERSAL_PIPES_FORBIDDEN_CIDRS\n              value: "10.9.0.0/16,fd00:1::/32"'; do
  assert_contains "$tmp_dir/raw.yaml" "$(printf "            - name: $want")"
done
# maxPipes unset renders no TRAVERSAL_PIPES_MAX (TRAVERSAL_PIPES_MAX_STREAMS is set).
if grep -qx -- '            - name: TRAVERSAL_PIPES_MAX' "$tmp_dir/raw.yaml"; then
  fail "did not expect TRAVERSAL_PIPES_MAX in $tmp_dir/raw.yaml"
fi
# Values from before the raw tunnel was the only one still upgrade: they are
# ignored, not refused.
render legacy-values "$fixtures/direct-export-values.yaml" --set pipes.enabled=false \
  --set-string maxTunnelsAllowed=4 \
  --set-string maxConcurrentRequests=4 --set-string reconnectInterval=1s --set-string maxBackoffDelay=1s
for legacy in TRAVERSAL_PIPES MAX_TUNNELS_ALLOWED MAX_CONCURRENT_REQUESTS RECONNECT_INTERVAL \
  MAX_BACKOFF_DELAY; do
  assert_not_contains "$tmp_dir/legacy-values.yaml" "$legacy"
done

# Capability roots: current, then next, as one PEM bundle; none, no setting.
assert_not_contains "$tmp_dir/raw.yaml" 'TRAVERSAL_CAPABILITY_ROOTS'
current_root=$'-----BEGIN CERTIFICATE-----\nY3VycmVudA==\n-----END CERTIFICATE-----\n'
next_root=$'-----BEGIN CERTIFICATE-----\nbmV4dA==\n-----END CERTIFICATE-----\n'
capability_roots() {
  awk '/name: TRAVERSAL_CAPABILITY_ROOTS/ { getline; gsub(/.*value: "|"$/, ""); print }' "$1" | base64 -d
}
no_keys=(--set-string pipes.capabilityKeys= --set-string pipes.capabilityIssuer=)
render raw-roots "$fixtures/direct-export-values.yaml" "${no_keys[@]}" \
  --set-string pipes.trustedRoots.current="$current_root"
[[ "$(capability_roots "$tmp_dir/raw-roots.yaml")" == "${current_root%$'\n'}" ]] ||
  fail "TRAVERSAL_CAPABILITY_ROOTS is not the current root"
assert_not_contains "$tmp_dir/raw-roots.yaml" 'TRAVERSAL_CAPABILITY_KEYS'
render raw-roots-rotation "$fixtures/direct-export-values.yaml" \
  --set-string pipes.trustedRoots.current="$current_root" \
  --set-string pipes.trustedRoots.next="$next_root"
[[ "$(capability_roots "$tmp_dir/raw-roots-rotation.yaml")" == "$current_root${next_root%$'\n'}" ]] ||
  fail "TRAVERSAL_CAPABILITY_ROOTS is not the current root then the next"

# Capability trust is refused at render when the connector would refuse it.
assert_render_fails no-capability-trust 'pipes.trustedRoots.current or pipes.capabilityKeys is required' \
  -f "$fixtures/direct-export-values.yaml" "${no_keys[@]}"
assert_render_fails next-root-only 'pipes.trustedRoots.current or pipes.capabilityKeys is required' \
  -f "$fixtures/direct-export-values.yaml" "${no_keys[@]}" --set-string pipes.trustedRoots.next="$next_root"
assert_render_fails keys-without-issuer 'pipes.capabilityIssuer is required with pipes.capabilityKeys' \
  -f "$fixtures/direct-export-values.yaml" --set-string pipes.capabilityIssuer=


# Every rendered container must satisfy the same security contract, including
# the optional telemetry sidecar; its writable queue remains on its own volume.
for scenario in direct sidecar disabled; do
  expected=1
  [[ "$scenario" == sidecar ]] && expected=2
  for field in 'runAsNonRoot: true' 'runAsUser: 65532' 'runAsGroup: 65532' \
    'allowPrivilegeEscalation: false' 'readOnlyRootFilesystem: true' 'mountPath: /tmp'; do
    actual=$(grep -Fc "$field" "$tmp_dir/$scenario.yaml")
    [[ "$actual" == "$expected" ]] || fail "$scenario: expected $expected occurrences of $field, got $actual"
  done
  assert_contains "$tmp_dir/$scenario.yaml" 'fsGroup: 65532'
  actual=$(grep -Fc 'type: RuntimeDefault' "$tmp_dir/$scenario.yaml")
  [[ "$actual" == "$((expected + 1))" ]] || fail "$scenario: missing pod or container seccomp profile"
  assert_contains "$tmp_dir/$scenario.yaml" $'          securityContext:\n            allowPrivilegeEscalation: false\n            capabilities:\n              drop:\n              - ALL\n            readOnlyRootFilesystem: true\n            runAsGroup: 65532\n            runAsNonRoot: true\n            runAsUser: 65532\n            seccompProfile:\n              type: RuntimeDefault\n          env:'
done
assert_contains "$tmp_dir/sidecar.yaml" 'mountPath: /var/lib/telemetry-sidecar'

# terminationGracePeriodSeconds is the single setting: the pod gets it, and the
# connector gets it as an env var and drains for it minus 15 s.
assert_contains "$tmp_dir/direct.yaml" $'      terminationGracePeriodSeconds: 45\n'
assert_contains "$tmp_dir/direct.yaml" $'            - name: TRAVERSAL_TERMINATION_GRACE_PERIOD_SECONDS\n              value: "45"\n'
assert_not_contains "$tmp_dir/direct.yaml" 'TRAVERSAL_PIPES_DRAIN_GRACE'
render grace "$fixtures/direct-export-values.yaml" --set terminationGracePeriodSeconds=135
assert_contains "$tmp_dir/grace.yaml" $'      terminationGracePeriodSeconds: 135\n'
assert_contains "$tmp_dir/grace.yaml" $'            - name: TRAVERSAL_TERMINATION_GRACE_PERIOD_SECONDS\n              value: "135"\n'
render grace-min "$fixtures/direct-export-values.yaml" --set terminationGracePeriodSeconds=16
assert_contains "$tmp_dir/grace-min.yaml" $'      terminationGracePeriodSeconds: 16\n'
assert_contains "$tmp_dir/grace-min.yaml" $'              value: "16"\n'
render grace-max "$fixtures/direct-export-values.yaml" --set terminationGracePeriodSeconds=86400
assert_contains "$tmp_dir/grace-max.yaml" $'      terminationGracePeriodSeconds: 86400\n'
assert_contains "$tmp_dir/grace-max.yaml" $'              value: "86400"\n'
assert_render_fails grace-too-long 'terminationGracePeriodSeconds must be at most 86400 (got 86401)' \
  -f "$fixtures/direct-export-values.yaml" --set terminationGracePeriodSeconds=86401
assert_render_fails grace-15 'terminationGracePeriodSeconds must be at least 16 (got 15)' \
  -f "$fixtures/direct-export-values.yaml" --set terminationGracePeriodSeconds=15
assert_render_fails grace-text 'terminationGracePeriodSeconds must be a whole number of seconds, 16 to 86400 (got "abc")' \
  -f "$fixtures/direct-export-values.yaml" --set-string terminationGracePeriodSeconds=abc
assert_render_fails grace-fraction 'terminationGracePeriodSeconds must be a whole number of seconds, 16 to 86400 (got "1.5")' \
  -f "$fixtures/direct-export-values.yaml" --set terminationGracePeriodSeconds=1.5

# A PodDisruptionBudget allows 25% of the replicas (rounded up by Kubernetes) to
# be evicted at once by default, can be set to an integer or to minAvailable
# instead, and is not rendered when off.
assert_contains "$tmp_dir/direct.yaml" $'apiVersion: policy/v1\nkind: PodDisruptionBudget\n'
assert_contains "$tmp_dir/direct.yaml" $'spec:\n  maxUnavailable: "25%"\n  unhealthyPodEvictionPolicy: AlwaysAllow\n  selector:\n    matchLabels:\n      app.kubernetes.io/name: traversal-connector-charts\n      app.kubernetes.io/instance: direct\n'
render pdb-min-available "$fixtures/direct-export-values.yaml" \
  --set podDisruptionBudget.maxUnavailable=null --set podDisruptionBudget.minAvailable=2
assert_contains "$tmp_dir/pdb-min-available.yaml" $'spec:\n  minAvailable: 2\n'
assert_not_contains "$tmp_dir/pdb-min-available.yaml" 'maxUnavailable'
render pdb-integer "$fixtures/direct-export-values.yaml" --set podDisruptionBudget.maxUnavailable=1
assert_contains "$tmp_dir/pdb-integer.yaml" $'spec:\n  maxUnavailable: 1\n'
render pdb-percent "$fixtures/direct-export-values.yaml" --set-string podDisruptionBudget.maxUnavailable=50%
assert_contains "$tmp_dir/pdb-percent.yaml" $'spec:\n  maxUnavailable: "50%"\n'
render pdb-disabled "$fixtures/direct-export-values.yaml" --set podDisruptionBudget.enabled=false
assert_not_contains "$tmp_dir/pdb-disabled.yaml" 'PodDisruptionBudget'
assert_render_fails pdb-both 'podDisruptionBudget.maxUnavailable and podDisruptionBudget.minAvailable cannot both be set' \
  -f "$fixtures/direct-export-values.yaml" --set podDisruptionBudget.minAvailable=2
assert_render_fails pdb-neither 'podDisruptionBudget needs maxUnavailable or minAvailable' \
  -f "$fixtures/direct-export-values.yaml" --set podDisruptionBudget.maxUnavailable=null

# unhealthyPodEvictionPolicy defaults to AlwaysAllow so a drain can evict unready
# pods; it can be changed, omitted with "", is checked, and is left out on
# clusters older than 1.27, which do not have the field.
render pdb-if-healthy "$fixtures/direct-export-values.yaml" \
  --set-string podDisruptionBudget.unhealthyPodEvictionPolicy=IfHealthyBudget
assert_contains "$tmp_dir/pdb-if-healthy.yaml" $'  unhealthyPodEvictionPolicy: IfHealthyBudget\n'
render pdb-policy-omitted "$fixtures/direct-export-values.yaml" \
  --set-string podDisruptionBudget.unhealthyPodEvictionPolicy=
assert_contains "$tmp_dir/pdb-policy-omitted.yaml" 'kind: PodDisruptionBudget'
assert_not_contains "$tmp_dir/pdb-policy-omitted.yaml" 'unhealthyPodEvictionPolicy'
assert_render_fails pdb-policy-invalid 'podDisruptionBudget.unhealthyPodEvictionPolicy must be IfHealthyBudget, AlwaysAllow, or "" to omit it' \
  -f "$fixtures/direct-export-values.yaml" --set-string podDisruptionBudget.unhealthyPodEvictionPolicy=Never
render pdb-old-cluster "$fixtures/direct-export-values.yaml" --kube-version 1.26.0
assert_contains "$tmp_dir/pdb-old-cluster.yaml" 'kind: PodDisruptionBudget'
assert_not_contains "$tmp_dir/pdb-old-cluster.yaml" 'unhealthyPodEvictionPolicy'
render pdb-min-cluster "$fixtures/direct-export-values.yaml" --kube-version 1.27.0
assert_contains "$tmp_dir/pdb-min-cluster.yaml" $'  unhealthyPodEvictionPolicy: AlwaysAllow\n'
# topologySpreadConstraints are passed through to the pod; unset, none renders.
assert_not_contains "$tmp_dir/direct.yaml" 'topologySpreadConstraints'
render spread "$fixtures/direct-export-values.yaml" \
  --set 'topologySpreadConstraints[0].maxSkew=1' \
  --set 'topologySpreadConstraints[0].topologyKey=kubernetes.io/hostname' \
  --set 'topologySpreadConstraints[0].whenUnsatisfiable=ScheduleAnyway' \
  --set 'topologySpreadConstraints[0].labelSelector.matchLabels.app\.kubernetes\.io/name=traversal-connector-charts'
assert_contains "$tmp_dir/spread.yaml" $'      topologySpreadConstraints:\n        - labelSelector:\n            matchLabels:\n              app.kubernetes.io/name: traversal-connector-charts\n          maxSkew: 1\n          topologyKey: kubernetes.io/hostname\n          whenUnsatisfiable: ScheduleAnyway'

# The connector sets Go's soft memory limit from its container's: the
# downward API renders limits.memory in bytes, and the connector takes 90%.
assert_contains "$tmp_dir/direct.yaml" $'            - name: TRAVERSAL_MEMORY_LIMIT_BYTES\n              valueFrom:\n                resourceFieldRef:\n                  containerName: connector\n                  resource: limits.memory\n                  divisor: "1"\n'
render no-memory-limit "$fixtures/direct-export-values.yaml" --set resources.limits.memory=null
assert_not_contains "$tmp_dir/no-memory-limit.yaml" 'TRAVERSAL_MEMORY_LIMIT_BYTES'

render security-overrides "$fixtures/direct-export-values.yaml" \
  --set podSecurityContext.runAsGroup=10001 \
  --set securityContext.runAsUser=10001
assert_contains "$tmp_dir/security-overrides.yaml" $'      securityContext:\n        fsGroup: 65532\n        runAsGroup: 10001\n        seccompProfile:\n          type: RuntimeDefault'
assert_contains "$tmp_dir/security-overrides.yaml" $'            readOnlyRootFilesystem: true\n            runAsGroup: 65532\n            runAsNonRoot: true\n            runAsUser: 10001\n            seccompProfile:\n              type: RuntimeDefault\n          env:'

echo "All chart tests passed."
