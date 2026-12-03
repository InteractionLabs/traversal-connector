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

## Redaction configuration

The connector redacts responses by the rules in a local rules file. With
remote config overrides on, Traversal can override them; an override replaces
the local rules entirely. With neither, the connector runs without redaction.

```yaml
configUpdates:
  enabled: true
  refreshInterval: "30s"
```

With overrides on, the connector does not start if it cannot fetch them or
they do not apply. With no overrides file, it starts on its local settings.

Provide inline TOML that the chart renders into a ConfigMap:

```yaml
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

See the [connector redaction documentation](../../README.md#redaction) for the
TOML format and validation.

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
