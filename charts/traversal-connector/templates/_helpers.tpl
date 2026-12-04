{{- define "traversal-connector.name" -}}
{{- default "traversal-connector" .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- /* Validate a routing-only host:port. Bracketed IPv6 (including zone IDs),
       IPv4, and DNS are accepted. The value is deliberately not included in
       errors because malformed input may contain credentials. */}}
{{- define "traversal-connector.validateConnectTo" -}}
{{- $name := .name -}}
{{- $address := .address | default "" -}}
{{- if $address -}}
{{- if not (regexMatch `^([^:/?#@[:space:]]+|\[[0-9A-Za-z_.:%-]+\]):[0-9]+$` $address) -}}
{{- fail (printf "%s must be a host:port (DNS, IPv4, or bracketed IPv6) without a scheme, path, query, fragment, or credentials." $name) -}}
{{- end -}}
{{- $port := regexFind `[0-9]+$` $address | atoi -}}
{{- if or (lt $port 1) (gt $port 65535) -}}
{{- fail (printf "%s port must be from 1 to 65535." $name) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- /* Capability trust, as the connector requires it at startup
       (TRAVERSAL_CAPABILITY_KEYS or TRAVERSAL_CAPABILITY_ROOTS; keys need
       TRAVERSAL_CAPABILITY_ISSUER): refused at render rather than found as a
       crash-looping pod. */}}
{{- define "traversal-connector.validateCapabilityTrust" -}}
{{- $pipes := .Values.pipes | default dict -}}
{{- $roots := $pipes.trustedRoots | default dict -}}
{{- $keys := $pipes.capabilityKeys | default "" | toString | trim -}}
{{- if not (or ($roots.current | default "" | trim) $keys) -}}
{{- fail "pipes.trustedRoots.current or pipes.capabilityKeys is required: the connector trusts no capability without one." -}}
{{- end -}}
{{- if and $keys (not ($pipes.capabilityIssuer | default "" | toString | trim)) -}}
{{- fail "pipes.capabilityIssuer is required with pipes.capabilityKeys." -}}
{{- end -}}
{{- end -}}

{{- /* The connector's identity, as it requires it at startup: a lower-case
       UUID connectorID (rawpipe.IsConnectorID), and controllerTLS's client
       certificate and key, without which no tunnel opens. A 0.9.x values
       file lacking either fails here, at render, rather than as a
       crash-looping rollout. */}}
{{- define "traversal-connector.validateIdentity" -}}
{{- $id := required "connectorID is required" .Values.connectorID | toString -}}
{{- if not (regexMatch `^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$` $id) -}}
{{- fail "connectorID must be the lower-case UUID Traversal provided, such as 6f1c0a52-8d3e-4b7a-9c21-5e4f3a2b1d00: connector 0.10.x refuses any other form." -}}
{{- end -}}
{{- $tls := .Values.controllerTLS | default dict -}}
{{- if not (or $tls.existingSecret (and $tls.certPEM $tls.keyPEM)) -}}
{{- fail "controllerTLS is required: set controllerTLS.existingSecret, or controllerTLS.certPEM and controllerTLS.keyPEM. Connector 0.10.x opens its tunnels with that client certificate." -}}
{{- end -}}
{{- end -}}

{{- define "traversal-connector.urlAuthority" -}}
{{- regexReplaceAll `^https://([^/]+).*$` . `${1}` -}}
{{- end -}}

{{- define "traversal-connector.authorityHostname" -}}
{{- $authority := . -}}
{{- if hasPrefix "[" $authority -}}
{{- regexReplaceAll `^\[([^]]+)\](?::[0-9]+)?$` $authority `${1}` -}}
{{- else -}}
{{- first (splitList ":" $authority) -}}
{{- end -}}
{{- end -}}

{{- define "traversal-connector.fullname" -}}
{{- if contains .Release.Name .Chart.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name "traversal-connector" | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "traversal-connector.labels" -}}
app.kubernetes.io/name: {{ include "traversal-connector.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end -}}

{{- define "traversal-connector.selectorLabels" -}}
app.kubernetes.io/name: {{ include "traversal-connector.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "traversal-connector.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "traversal-connector.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "traversal-connector.imageTag" -}}
{{- default .Chart.AppVersion .Values.image.tag -}}
{{- end -}}

{{- define "traversal-connector.imageReference" -}}
{{- $repository := .Values.image.repository -}}
{{- $tag := include "traversal-connector.imageTag" . -}}
{{- $digest := .Values.image.digest -}}
{{- if and (ne $digest nil) (not (and (kindIs "string" $digest) (regexMatch `^(sha256:[0-9a-f]{64})?$` $digest))) -}}
{{- fail "image.digest must be empty or a SHA-256 digest (sha256: followed by 64 lowercase hexadecimal characters)." -}}
{{- end -}}
{{- if $digest -}}
{{- $hostLabel := `[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?` -}}
{{- $registry := printf `(?:%s(?:\.%s)*|\[[0-9A-Fa-f:]+\])(?::[0-9]+)?` $hostLabel $hostLabel -}}
{{- $component := `[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*` -}}
{{- $repositoryPattern := printf `^(?:%s/)?%s(?:/%s)*$` $registry $component $component -}}
{{- if not (and (kindIs "string" $repository) (regexMatch $repositoryPattern $repository)) -}}
{{- fail "image.repository must be an image repository name without a scheme, tag, or digest when image.digest is set (a registry port is allowed)." -}}
{{- end -}}
{{- if not (regexMatch `^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$` $tag) -}}
{{- fail "image.tag (or the chart appVersion when image.tag is empty) must be a plain image tag when image.digest is set." -}}
{{- end -}}
{{- printf "%s:%s@%s" $repository $tag $digest -}}
{{- else -}}
{{- printf "%s:%s" (toString $repository) $tag -}}
{{- end -}}
{{- end -}}

{{- /* Where the controllerTLS Secret (tls.crt, tls.key, optional ca.crt) is
       mounted, in both the connector and the telemetry sidecar. */}}
{{- define "traversal-connector.controllerTLSDir" -}}
/etc/traversal-tls/controller
{{- end -}}

{{- /* The chart hands TLS material over as files, mounted 0440 and readable
       by the containers only through the pod's fsGroup, and as TLS_DIR, which
       images before v0.10.3 do not read: such an image would crash-loop asking
       for the env vars this chart no longer sets. Only a pinned image.tag is
       checked: the default is the chart's own appVersion, the image released
       with it. Tags that are not a release version (sha-*, prerelease-*, dev)
       are not checked. */}}
{{- define "traversal-connector.validateTLSFiles" -}}
{{- if not (dig "fsGroup" nil (.Values.podSecurityContext | default dict)) -}}
{{- fail "podSecurityContext.fsGroup is required: the TLS Secrets are mounted mode 0440 and the containers read them through that group." -}}
{{- end -}}
{{- $tag := .Values.image.tag | default "" | toString -}}
{{- if and (regexMatch `^v?[0-9]+\.[0-9]+\.[0-9]+$` $tag) (semverCompare "<0.10.3" $tag) -}}
{{- fail (printf "image.tag %s is older than this chart supports: the chart delivers controller TLS as files through TLS_DIR, which needs connector v0.10.3 or later." $tag) -}}
{{- end -}}
{{- end -}}

{{- /* A PEM value for a chart-rendered Secret. The connector accepted
       base64-encoded PEM through env, and still does from files, but the
       telemetry sidecar reads the files as PEM, so a base64 value is decoded
       here rather than left for one reader to reject. Anything that does not
       decode to PEM is kept as given, for the connector to report. */}}
{{- define "traversal-connector.pem" -}}
{{- $decoded := trim . | b64dec -}}
{{- if and (not (hasPrefix "-----BEGIN" (trim .))) (hasPrefix "-----BEGIN" $decoded) -}}
{{- $decoded -}}
{{- else -}}
{{- . -}}
{{- end -}}
{{- end -}}

{{- /* Whether the forwarder sidecar is part of this release, as a non-empty
       string for truth. disableTelemetry is the master switch: it silences the
       forwarder too, so opting out never also requires opting out of the sidecar
       it feeds. Both the pod and its config must agree, or a disabled release
       leaves an orphaned ConfigMap behind. */}}
{{- define "traversal-connector.sidecarEnabled" -}}
{{- if and .Values.otel.sidecar.enabled (not .Values.disableTelemetry) -}}
true
{{- end -}}
{{- end -}}

{{- /* The OTLP transport otel.protocol selects, "grpc" or "http", as the
       connector maps it: grpc and http/protobuf export over gRPC, and http/json
       or no value over OTLP/HTTP. The forwarder sidecar egresses over the same
       transport, so the endpoints receive the same thing with it on or off. */}}
{{- define "traversal-connector.otlpTransport" -}}
{{- if has (.Values.otel.protocol | default "" | toString) (list "grpc" "http/protobuf") -}}
grpc
{{- else -}}
http
{{- end -}}
{{- end -}}

{{- /* Resolved OTLP endpoint for one signal ("metrics" | "traces" | "logs"),
       falling back to Traversal's hosted ingest when unset. The default's shape
       follows the transport: OTLP/gRPC takes a host:port and names the signal in
       the request, while OTLP/HTTP names it in the path. */}}
{{- define "traversal-connector.otlpEndpoint" -}}
{{- $explicit := index .root.Values.otel (printf "%sEndpoint" .signal) -}}
{{- if $explicit -}}
{{- $explicit -}}
{{- else if eq (include "traversal-connector.otlpTransport" .root) "grpc" -}}
https://telemetry.traversal.com:4317
{{- else -}}
https://telemetry.traversal.com/v1/{{ .signal }}
{{- end -}}
{{- end -}}
