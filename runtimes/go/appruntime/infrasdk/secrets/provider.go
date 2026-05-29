package secrets

import "encoding/json"

// providersConfig is the JSON shape of the ENCORE_SECRET_PROVIDERS env var.
type providersConfig struct {
	Providers map[string]providerEntry `json:"providers,omitempty"`
	Refs      map[string]refEntry      `json:"refs,omitempty"`
}

type providerEntry struct {
	Type   string          `json:"type"`
	Config json.RawMessage `json:"config,omitempty"`
}

type refEntry struct {
	Provider string `json:"provider"`
	ID       string `json:"id"`
	Version  string `json:"version,omitempty"`
}
