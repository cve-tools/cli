package config

import (
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

const (
	DefaultBaseURL = "https://app.cvetools.com"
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

func Load() *Config {
	cfg := &Config{
		BaseURL: DefaultBaseURL,
		Output:  "table",
	}

	data, err := os.ReadFile(Path())
	if err != nil {
		return cfg
	}
	_ = yaml.Unmarshal(data, cfg)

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
