package settings

import (
	"errors"
	"net/url"
)

// ConfigURL keeps only the controller origin and uses the gateway's fixed path.
// Organization authorization comes from mTLS, never the URL.
func (cfg Static) ConfigURL() (string, error) {
	controller, err := url.Parse(cfg.TraversalControllerURL)
	if err != nil || controller.Hostname() == "" {
		return "", errors.New("invalid controller URL")
	}
	return (&url.URL{
		Scheme: controller.Scheme,
		Host:   controller.Host,
		Path:   "/v1/config/" + cfg.ConnectorID,
	}).String(), nil
}
