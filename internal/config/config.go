package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type UserConfig struct {
	ExtraRoots          []string `json:"extra_roots,omitempty"`
	ExcludePaths        []string `json:"exclude_paths,omitempty"`
	DisabledRules       []string `json:"disabled_rules,omitempty"`
	DefaultMinAge       string   `json:"default_min_age,omitempty"`
	DefaultMode         string   `json:"default_mode,omitempty"`
	IncludeSystemCaches *bool    `json:"include_system_caches,omitempty"`
	Workers             int      `json:"workers,omitempty"`
}

type Paths struct {
	BaseDir    string
	ConfigFile string
	RulesDir   string
	PlansDir   string
	StagingDir string
	AuditFile  string
}

func ResolvePaths() (Paths, error) {
	base := strings.TrimSpace(os.Getenv("DISKSWEEP_CONFIG_DIR"))
	if base == "" {
		xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME"))
		if xdg != "" {
			base = filepath.Join(xdg, "disksweep")
		} else {
			home, err := os.UserHomeDir()
			if err != nil || home == "" {
				return Paths{}, fmt.Errorf("resolve user home directory: %w", err)
			}
			base = filepath.Join(home, ".config", "disksweep")
		}
	}
	absBase, err := filepath.Abs(base)
	if err != nil {
		return Paths{}, err
	}
	return Paths{
		BaseDir:    absBase,
		ConfigFile: filepath.Join(absBase, "config.json"),
		RulesDir:   filepath.Join(absBase, "rules.d"),
		PlansDir:   filepath.Join(absBase, "plans"),
		StagingDir: filepath.Join(absBase, "staging"),
		AuditFile:  filepath.Join(absBase, "audit.jsonl"),
	}, nil
}

func LoadUserConfig(paths Paths) (UserConfig, error) {
	var cfg UserConfig
	raw, err := os.ReadFile(paths.ConfigFile)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil
		}
		return cfg, fmt.Errorf("read config %s: %w", paths.ConfigFile, err)
	}
	cleaned := StripJSONComments(raw)
	if len(bytes.TrimSpace(cleaned)) == 0 {
		return cfg, nil
	}
	dec := json.NewDecoder(bytes.NewReader(cleaned))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return cfg, fmt.Errorf("parse config %s: %w", paths.ConfigFile, err)
	}
	return cfg, nil
}

// StripJSONComments allows JSONC (// line comments and /* block comments */) in config and rule files.
func StripJSONComments(src []byte) []byte {
	out := make([]byte, 0, len(src))
	inString := false
	escaped := false
	n := len(src)
	for i := 0; i < n; i++ {
		c := src[i]
		if inString {
			out = append(out, c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			out = append(out, c)
			continue
		}
		if c == '/' && i+1 < n && src[i+1] == '/' {
			i += 2
			for i < n && src[i] != '\n' {
				i++
			}
			if i < n {
				out = append(out, '\n')
			}
			continue
		}
		if c == '/' && i+1 < n && src[i+1] == '*' {
			i += 2
			for i+1 < n && (src[i] != '*' || src[i+1] != '/') {
				if src[i] == '\n' {
					out = append(out, '\n')
				}
				i++
			}
			i++
			continue
		}
		out = append(out, c)
	}
	return out
}

func ExpandHome(p string) string {
	p = strings.TrimSpace(p)
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, "~\\") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			if p == "~" {
				return home
			}
			return filepath.Join(home, p[2:])
		}
	}
	return os.ExpandEnv(p)
}
