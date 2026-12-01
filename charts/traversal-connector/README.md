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

## Connector image

By default the connector image is `image.repository:image.tag`, with the
chart's `appVersion` used when `image.tag` is empty. To pin the image, set
`image.digest` to `sha256:` followed by 64 lowercase hexadecimal characters.
The connector then uses `repository:tag@sha256:…`: the tag identifies the
release and the digest selects what Kubernetes pulls. Set `image.repository`
to a repository name with no scheme, tag, or digest; a registry port is
allowed (for example, `registry.example.invalid:5000/team/connector`).

When changing the pinned release, update `image.digest` to the verified digest
in that repository and set `image.tag` to the matching plain tag. If you leave
`image.tag` empty, the chart's `appVersion` must match the image version. This
tag also supplies telemetry's `SERVICE_VERSION`. Changing the tag alone still
pulls the old digest. To resume tag-only pulls, set `image.digest: ""` in the
effective values (or pass `--set-string image.digest=`). Omitting the key can
retain a previous pin when reusing release values.

Use a chart release that supports `image.digest`; older charts can ignore this
setting and pull by tag. Verify the rendered image reference before applying
the values. Pin a connector release compatible with the chart: the
[mounted TLS files](#tls-failures-after-restarting-a-connector) require
connector v0.10.3 or later.
The chart validates the digest format and rejects explicitly configured older
release tags, but cannot tell which version a digest contains. The telemetry
sidecar keeps its own image configuration.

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
