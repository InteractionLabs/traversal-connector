# Connector chart

By default, the connector and optional telemetry sidecar run as UID/GID 65532, drop all
Linux capabilities, disable privilege escalation, use `RuntimeDefault`
seccomp, and have read-only root filesystems. Each container has a separate
writable `/tmp` volume. The telemetry sidecar's existing queue volume stays
writable through the pod's `fsGroup: 65532`.

`securityContext` configures the connector container, and `podSecurityContext`
configures the pod, including its default seccomp profile and volume group.
The telemetry sidecar retains its own container security context. When
overriding user or group IDs, keep the writable volumes accessible to both
containers.

## Upgrading

Upgrade the existing release in place:

```bash
helm upgrade <release> <chart> --version <version> -n <namespace> -f <values.yaml>
```

Do not install a new version as a second release next to the old one. Both
releases register the same connector ID. Traversal sends that connector's
traffic to whichever pods hold a 0.10 or later tunnel, so the new release
takes all the traffic as soon as it connects. Workload names, labels and
service accounts are derived from the release name. A second release
therefore does not match network policies, mesh policies or annotations that
were set for the first one.

Settings applied outside this chart, for example sidecar annotations added
with `kubectl patch`, are lost on a fresh install. Move them into
`podAnnotations` and `podLabels` before you upgrade.

## Running inside a service mesh

The connector reaches its destinations from its own pod. If a destination
requires mesh mTLS, for example Istio with a STRICT `PeerAuthentication`, the
connector pod needs a mesh sidecar. A pod without a sidecar sends plaintext,
which the mesh drops: requests to that destination time out, while
destinations outside the mesh keep working.

Enable the sidecar in your values. For Istio:

```yaml
podLabels:
  sidecar.istio.io/inject: "true"
podAnnotations:
  sidecar.istio.io/nativeSidecar: "true"
```

To check, list the pod's init containers. A native sidecar runs as an init
container, not in `spec.containers`.

```bash
kubectl -n <namespace> get pods -l app.kubernetes.io/instance=<release> \
  -o custom-columns=NAME:.metadata.name,INIT:.spec.initContainers[*].name
```

The connector's tunnels to Traversal are TLS on port 443 with their own
mTLS, and the sidecar passes them through unchanged. If the mesh allows only
registered outbound hosts (`outboundTrafficPolicy: REGISTRY_ONLY`), add a
`ServiceEntry` for the controller host.

## Redaction configuration

Enable OTA (`configUpdates.enabled: true`), a local source, both, or neither.
The connector uses one source, never a merge of two:

1. **OTA**, when its first fetch at start succeeds;
2. else the **local rules**, when a local source is enabled;
3. else **no redaction**.

With OTA alone, a failed first fetch stops the connector from starting, so it
never runs unredacted. With a local source as well, it starts on the local
rules and logs a warning instead.

For remote (S3-backed OTA) configuration, the config document should be published
before enabling polling:

```yaml
configUpdates:
  enabled: true
  refreshInterval: "30s"
```

For a local file, provide inline TOML that the chart renders into a ConfigMap:

```yaml
configUpdates:
  enabled: false
redaction:
  enabled: true
  reloadInterval: "10s"
  rulesContent: |
    version = "1"
    [[rules]]
    name = "token"
    type = "regex"
    pattern = 'secret'
    replacement = "[REDACTED]"
    hosts = ['api\.example\.com']
```

Alternatively, leave `rulesContent` empty and set exactly one of
`redaction.existingConfigMap` or `redaction.existingSecret` to a resource in the
release namespace containing the key `redaction-rules.toml`.

See the [connector redaction documentation](../../README.md#redaction) for both
TOML formats, validation, and switching sources.

## Disruption and draining

A node autoscaler consolidates or replaces nodes, and a node drain
evicts pods: voluntary disruptions that can take several replicas at once. A
stopping connector refuses new pipes, then lets open ones finish for
a drain period before it ends them. The drain is request-aware: an idle
connector exits at once, so the time only matters while requests are in flight.

- `podDisruptionBudget` allows up to a quarter of the replicas to be
  voluntarily evicted at once by default (`maxUnavailable: "25%"`), so the
  others keep serving while they drain. Kubernetes rounds the percentage up, so
  at least one replica can always be evicted: 5 replicas allow 2, 3 allow 1, and
  1 allows 1. A budget that scales with the replica count keeps node rotations
  moving on a large install. Set `maxUnavailable: 1` to evict one replica at a
  time. Set `minAvailable` instead, with `maxUnavailable` set to `null`; setting both
  fails at render. `podDisruptionBudget.enabled: false` renders none.
  `podDisruptionBudget.unhealthyPodEvictionPolicy` defaults to `AlwaysAllow`, so
  a drain can always evict unready pods and replace a stuck node while the budget
  still protects ready ones; `IfHealthyBudget` restores the Kubernetes default,
  `""` omits the field, and clusters older than 1.27 never get it.
- `terminationGracePeriodSeconds` (default `45`) is the single setting for how
  long a stopping connector may take. The chart gives it to the pod and to the
  connector, which drains for this value minus 15 seconds (the rest covers probe
  shutdown, telemetry flush, and margin), so the default is a 30 second drain.
  Size it to the longest request you expect. It must be a whole number of
  seconds, 16 to 86400; the chart fails to render otherwise.
- On Kubernetes 1.29 and later, the telemetry sidecar runs as a native sidecar
  and stops only after the connector exits, so telemetry from the drain still
  reaches Traversal. On older clusters it is a regular container and stops when
  the drain starts.
- `topologySpreadConstraints` is passed to the pod as given. Spreading replicas
  across nodes limits how many of them one node removal takes at once.

```yaml
terminationGracePeriodSeconds: 135 # a 2 minute drain
topologySpreadConstraints:
  - maxSkew: 1
    topologyKey: kubernetes.io/hostname
    whenUnsatisfiable: ScheduleAnyway
    labelSelector:
      matchLabels:
        app.kubernetes.io/name: traversal-connector-charts
        app.kubernetes.io/instance: my-release
```

## TLS failures after restarting a connector

An existing tunnel can survive while new connections fail certificate
validation. Check new pods' readiness and tunnel establishment after an
upgrade, even if Helm reports `deployed`.

Validate the presented chain with the current issuing root and CRL:

```bash
openssl verify -purpose sslclient -CAfile current-root-ca.pem \
  -untrusted client-chain.pem -crl_check -CRLfile current-crl.pem \
  client-chain.pem
```

An older intermediate can lack CRL-signing permission even when the current
CA certificate has it. Refresh the full client chain through the issuing
control plane and validate it again. If validation then reports that the leaf
is revoked, obtain an authorized replacement certificate; do not remove CRL
checking or restore a revoked credential.

Update `controllerTLS.existingSecret` or the inline `controllerTLS.certPEM`
and `keyPEM` values through your existing secret-management workflow. For an
existing Secret, restart the Deployment after updating it: the Secret is
mounted at `/etc/traversal-tls/controller`, and the connector and sidecar read
it only at startup. Inline certificate changes update the pod-template checksum
automatically.

Since chart 0.10.3 the controller key, certificate and CA, and the upstream CA,
are mounted as files rather than passed through environment variables. The
chart sets `TLS_DIR`, which connector images before v0.10.3 do not read, so do
not pin `image.tag` below v0.10.3 with this chart; the chart refuses to render
an older release tag. The mounts are mode 0440 and readable through the pod's
`fsGroup`, so `podSecurityContext.fsGroup` must stay set.
