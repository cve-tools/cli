package config

import (
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

const (
	DefaultBaseURL = "https://cve.tools"
	configFile     = ".cvetools.yaml"
)

type Config struct {
	APIKey  string `yaml:"api_key"`
	BaseURL string `yaml:"base_url"`
	Output  string `yaml:"output"` // "table" or "json"
}

func Path() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return configFile
	}
	return filepath.Join(home, configFile)
}

// Load reads the config file, if there is one, then the environment, which wins:
// CI has no file, only CVETOOLS_API_KEY and CVETOOLS_BASE_URL.
func Load() *Config {
	cfg := &Config{
		BaseURL: DefaultBaseURL,
		Output:  "table",
	}

	if data, err := os.ReadFile(Path()); err == nil {
		_ = yaml.Unmarshal(data, cfg)
	}

	if v := os.Getenv("CVETOOLS_API_KEY"); v != "" {
		cfg.APIKey = v
	}
	if v := os.Getenv("CVETOOLS_BASE_URL"); v != "" {
		cfg.BaseURL = v
	}

	if cfg.BaseURL == "" {
		cfg.BaseURL = DefaultBaseURL
	}

	return cfg
}

func (c *Config) Save() error {
	data, err := yaml.Marshal(c)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	return os.WriteFile(Path(), data, 0600)
}

func Clear() error {
	return os.Remove(Path())
}
