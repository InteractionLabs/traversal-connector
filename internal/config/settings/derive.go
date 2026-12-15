package settings

import "strings"

// Derive sets the settings computed from others, once the tagged ones are
// read. Only Static settings are derived. It runs on every set of settings
// the connector builds, whatever their source, before Check.
func Derive(s *Static) error {
	// Strip surrounding quotes. docker-compose list-syntax env vars
	// (- KEY="val") keep the quotes as part of the value, which would otherwise
	// be sent verbatim in the X-Traversal-Connector-ID header and never match
	// the unquoted routing key used by requests.
	s.ConnectorID = strings.Trim(s.ConnectorID, `"'`)
	// Opting out of telemetry is absolute: it drops any endpoints configured
	// anyway, so an empty endpoint keeps one meaning downstream, that no
	// exporter starts. The caller announces that state, because config
	// loading runs before a logger exists.
	if s.DisableTelemetry {
		s.OTLPMetricsEndpoint, s.OTLPTracesEndpoint, s.OTLPLogsEndpoint = "", "", ""
		s.OTLPConnectTo = ""
	}
	var err error
	if s.UpstreamTLSCA, err = loadUpstreamTLSCA(*s); err != nil {
		return err
	}
	if err := loadUpstreamClientTLS(s); err != nil {
		return err
	}
	return loadControllerTLS(s)
}
