package settings

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
)

// pemPrefix is used to detect raw PEM content in certificate values.
const pemPrefix = "-----BEGIN"

var systemCertPool = x509.SystemCertPool

// BuildClientTLSConfig builds the *tls.Config for mTLS to the Traversal SaaS
// from the configured client certificate and, when set, the CA that verifies
// the server. Without a CA the system trust store applies.
//
// Returns (nil, nil) when no client certificate/key is configured, letting the
// caller apply its own non-mTLS fallback.
func BuildClientTLSConfig(cfg Static) (*tls.Config, error) {
	if cfg.TLSCert == nil || cfg.TLSKey == nil {
		return nil, nil //nolint:nilnil // absence of certs is a valid state.
	}
	cert, err := tls.X509KeyPair([]byte(*cfg.TLSCert), []byte(*cfg.TLSKey))
	if err != nil {
		return nil, fmt.Errorf("parse client TLS certificate: %w", err)
	}

	tlsConfig := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}

	if cfg.TLSCA != nil && *cfg.TLSCA != "" {
		if tlsConfig.RootCAs, err = SystemPoolWith(*cfg.TLSCA, "controller"); err != nil {
			return nil, err
		}
	}

	return tlsConfig, nil
}

// SystemPoolWith is the system roots plus the PEM CA certificates in caPEM,
// for the TLS that what names (controller, upstream).
func SystemPoolWith(caPEM, what string) (*x509.CertPool, error) {
	pool, err := systemCertPool()
	if err != nil {
		return nil, fmt.Errorf("failed to load system certificate pool for %s TLS: %w", what, err)
	}
	if !pool.AppendCertsFromPEM([]byte(caPEM)) {
		return nil, fmt.Errorf("failed to parse %s CA certificate", what)
	}
	return pool, nil
}

// loadUpstreamTLSCA reads UPSTREAM_TLS_CA_BASE64 or UPSTREAM_TLS_CA_FILE.
// Both set is rejected rather than resolved by precedence, so no CA is
// silently ignored.
func loadUpstreamTLSCA(s Static) (*string, error) {
	if s.UpstreamTLSCABase64 != "" && s.UpstreamTLSCAFile != "" {
		return nil, errors.New(
			"UPSTREAM_TLS_CA_BASE64 and UPSTREAM_TLS_CA_FILE are mutually exclusive: set only one",
		)
	}
	if s.UpstreamTLSCAFile == "" {
		return decodeCertificate(s.UpstreamTLSCABase64), nil
	}
	contents, err := os.ReadFile(s.UpstreamTLSCAFile)
	if err != nil {
		return nil, fmt.Errorf("read UPSTREAM_TLS_CA_FILE: %w", err)
	}
	ca := filePEM(contents)
	return &ca, nil
}

// loadUpstreamClientTLS reads the optional client certificate and private key
// for mTLS to customer systems from UPSTREAM_TLS_CERT_FILE and
// UPSTREAM_TLS_KEY_FILE. Setting only one is rejected so a partial mTLS
// configuration fails at startup.
func loadUpstreamClientTLS(s *Static) error {
	if s.UpstreamTLSCertFile == "" && s.UpstreamTLSKeyFile == "" {
		return nil
	}
	if s.UpstreamTLSCertFile == "" || s.UpstreamTLSKeyFile == "" {
		return errors.New("UPSTREAM_TLS_CERT_FILE and UPSTREAM_TLS_KEY_FILE must both be set")
	}
	cert, err := readPEMFile("UPSTREAM_TLS_CERT_FILE", s.UpstreamTLSCertFile)
	if err != nil {
		return err
	}
	key, err := readPEMFile("UPSTREAM_TLS_KEY_FILE", s.UpstreamTLSKeyFile)
	if err != nil {
		return err
	}
	s.UpstreamTLSCert, s.UpstreamTLSKey = cert, key
	return nil
}

// readPEMFile reads path as raw or base64-encoded PEM, rejecting missing,
// unreadable, or empty files without quoting file contents.
func readPEMFile(envVar, path string) (*string, error) {
	//nolint:gosec // G304: path is operator-set config, as UPSTREAM_TLS_CA_FILE is.
	contents, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrPermission):
		return nil, fmt.Errorf(
			"read %s: %w (a Secret mounted 0440 is readable only through the pod's fsGroup)",
			envVar,
			err,
		)
	case err != nil:
		return nil, fmt.Errorf("read %s: %w", envVar, err)
	}
	if strings.TrimSpace(string(contents)) == "" {
		return nil, fmt.Errorf("%s is empty", envVar)
	}
	pem := filePEM(contents)
	return &pem, nil
}

// loadControllerTLS sets s's controller mTLS material from TLS_DIR, a
// directory in the kubernetes.io/tls Secret layout (tls.crt, tls.key and an
// optional ca.crt), or from the legacy TLS_*_BASE64 variables. TLS_DIR keeps
// the private key out of the process environment. Combining the two is
// rejected rather than resolved by precedence, so no material is silently
// ignored.
func loadControllerTLS(s *Static) error {
	legacy := []struct{ name, value string }{
		{"TLS_CERT_BASE64", s.TLSCertBase64},
		{"TLS_KEY_BASE64", s.TLSKeyBase64},
		{"TLS_CA_BASE64", s.TLSCABase64},
	}
	if s.TLSDir == "" {
		for _, v := range legacy {
			if v.value != "" {
				s.LegacyTLSEnvVars = append(s.LegacyTLSEnvVars, v.name)
			}
		}
		s.TLSCert = decodeCertificate(s.TLSCertBase64)
		s.TLSKey = decodeCertificate(s.TLSKeyBase64)
		s.TLSCA = decodeCertificate(s.TLSCABase64)
		return nil
	}
	for _, v := range legacy {
		if v.value != "" {
			return fmt.Errorf("TLS_DIR and %s are mutually exclusive: set only one source", v.name)
		}
	}
	var err error
	if s.TLSCert, err = readTLSFile(s.TLSDir, "tls.crt", true); err != nil {
		return err
	}
	if s.TLSKey, err = readTLSFile(s.TLSDir, "tls.key", true); err != nil {
		return err
	}
	s.TLSCA, err = readTLSFile(s.TLSDir, "ca.crt", false)
	return err
}

// readTLSFile reads TLS_DIR/name as raw or base64-encoded PEM, the forms the
// TLS_*_BASE64 variables accept, so a Secret that worked through env keeps
// working mounted. A missing or empty optional file is nil; a missing or empty
// required file is an error.
func readTLSFile(dir, name string, required bool) (*string, error) {
	//nolint:gosec // G304: TLS_DIR is operator-set config, as UPSTREAM_TLS_CA_FILE is.
	contents, err := os.ReadFile(filepath.Join(dir, name))
	switch {
	case errors.Is(err, fs.ErrNotExist) && !required:
		return nil, nil //nolint:nilnil // an absent optional file is unset.
	case errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf(
			"read TLS_DIR %s: %w (does the controller TLS Secret have key %s?)", name, err, name,
		)
	case errors.Is(err, fs.ErrPermission):
		return nil, fmt.Errorf(
			"read TLS_DIR %s: %w (a Secret mounted 0440 is readable only through the pod's fsGroup)",
			name,
			err,
		)
	case err != nil:
		return nil, fmt.Errorf("read TLS_DIR %s: %w", name, err)
	}
	pem := strings.TrimSpace(string(contents))
	if pem == "" {
		if !required {
			return nil, nil //nolint:nilnil // an empty optional file is unset.
		}
		return nil, fmt.Errorf("TLS_DIR %s is empty", name)
	}
	pem = filePEM(contents)
	return &pem, nil
}

// filePEM is a mounted file's PEM: raw PEM as-is, anything else base64-decoded
// as DecodePEM does, ignoring the trailing newline an editor or kubectl adds.
func filePEM(contents []byte) string {
	if trimmed := strings.TrimSpace(string(contents)); !strings.HasPrefix(trimmed, pemPrefix) {
		return DecodePEM(trimmed)
	}
	return string(contents)
}

// decodeCertificate is DecodePEM for an optional value: unset is nil.
func decodeCertificate(encoded string) *string {
	if encoded == "" {
		return nil
	}
	decoded := DecodePEM(encoded)
	return &decoded
}

// DecodePEM accepts PEM raw or base64-encoded, the install command's form.
// A value that starts with "-----BEGIN" is returned as-is; otherwise it is
// base64-decoded, or returned as-is, with a warning, if that fails.
func DecodePEM(v string) string {
	if strings.HasPrefix(v, pemPrefix) {
		return v
	}
	decoded, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		slog.Warn("failed to decode base64 certificate, using as-is", "error", err)
		return v
	}
	return string(decoded)
}
