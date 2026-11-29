package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const appName = "nulldpi"

const (
	modeProxy  = "proxy"
	modePacket = "packet"
)

// Config is persisted in ~/.config/nulldpi/config.json.
type Config struct {
	Mode       string   `json:"mode"`
	Bind       string   `json:"bind,omitempty"`
	Hosts      string   `json:"hosts,omitempty"`
	Strategy   string   `json:"strategy"`
	Port       int      `json:"port"`
	SocksPort  int      `json:"socks_port"`
	SocksUser  string   `json:"socks_user,omitempty"`
	SocksPass  string   `json:"socks_pass,omitempty"`
	HTTPMods   []string `json:"http_mods,omitempty"`
	FakeTTL    int      `json:"fake_ttl,omitempty"`
	FakeMD5    bool     `json:"fake_md5,omitempty"`
	FakeSNI    string   `json:"fake_sni,omitempty"`
	DoH        []string `json:"doh"`
	TimeoutSec int      `json:"timeout_sec"`
}

// httpModNames are the plain-HTTP header tweaks we can apply in userspace.
var httpModNames = map[string]bool{"dcsmix": true}

func defaultConfig() Config {
	return Config{
		Mode:       modeProxy,
		Bind:       "127.0.0.1",
		Strategy:   "none",
		Port:       8844,
		SocksPort:  8845,
		FakeTTL:    4,
		DoH:        []string{"https://1.1.1.1/dns-query", "https://1.0.0.1/dns-query"},
		TimeoutSec: 10,
	}
}

func (c *Config) normalize() {
	d := defaultConfig()
	if c.Bind == "" {
		c.Bind = d.Bind
	}
	if c.Mode == "" {
		c.Mode = d.Mode
	}
	if c.Strategy == "" {
		c.Strategy = d.Strategy
	}
	if c.Port == 0 {
		c.Port = d.Port
	}
	if c.SocksPort == 0 {
		c.SocksPort = d.SocksPort
	}
	if c.FakeTTL <= 0 {
		c.FakeTTL = d.FakeTTL
	}
	if c.FakeTTL > 255 {
		c.FakeTTL = 255
	}
	if c.SocksUser == "" {
		c.SocksPass = ""
	}
	if len(c.HTTPMods) > 0 {
		var keep []string
		for _, m := range c.HTTPMods {
			m = strings.ToLower(strings.TrimSpace(m))
			if httpModNames[m] {
				keep = append(keep, m)
			}
		}
		c.HTTPMods = keep
	}
	if len(c.DoH) == 0 {
		c.DoH = d.DoH
	}
	if c.TimeoutSec <= 0 {
		c.TimeoutSec = d.TimeoutSec
	}
}

func (c Config) timeout() time.Duration {
	return time.Duration(c.TimeoutSec) * time.Second
}

func (c Config) fakeOptions() fakeOptions {
	return fakeOptions{TTL: c.FakeTTL, MD5: c.FakeMD5, SNI: c.FakeSNI}
}

// socksAuthFlag renders the user:pass pair used by --socks-auth.
func (c Config) socksAuthFlag() string {
	if c.SocksUser == "" {
		return ""
	}
	return c.SocksUser + ":" + c.SocksPass
}

func splitSocksAuth(v string) (string, string, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", "", nil
	}
	user, pass, ok := strings.Cut(v, ":")
	if !ok || user == "" {
		return "", "", fmt.Errorf("invalid --socks-auth %q (use user:pass)", v)
	}
	return user, pass, nil
}

func userConfigDir() (string, error) {
	base := os.Getenv("XDG_CONFIG_HOME")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		base = filepath.Join(home, ".config")
	}
	dir := filepath.Join(base, appName)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	return dir, nil
}

func userStateDir() (string, error) {
	base := os.Getenv("XDG_STATE_HOME")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		base = filepath.Join(home, ".local", "state")
	}
	dir := filepath.Join(base, appName)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	return dir, nil
}

func configFile() (string, error) {
	dir, err := userConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "config.json"), nil
}

func stateFile(name string) (string, error) {
	dir, err := userStateDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, name), nil
}

func loadConfig() Config {
	cfg := defaultConfig()
	path, err := configFile()
	if err != nil {
		return cfg
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg
	}
	_ = json.Unmarshal(data, &cfg)
	cfg.normalize()
	return cfg
}

func saveConfig(cfg Config) error {
	cfg.normalize()
	path, err := configFile()
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, 0o644)
}

func pidPath() string {
	p, err := stateFile("pid")
	if err != nil {
		return "/tmp/nulldpi.pid"
	}
	return p
}

func logPath() string {
	p, err := stateFile("proxy.log")
	if err != nil {
		return "/tmp/nulldpi.log"
	}
	return p
}

func readPID() (int, bool) {
	data, err := os.ReadFile(pidPath())
	if err != nil {
		return 0, false
	}
	pid, err := strconv.Atoi(string(trimSpaceBytes(data)))
	if err != nil || pid <= 0 {
		return 0, false
	}
	return pid, true
}

func trimSpaceBytes(b []byte) []byte {
	start, end := 0, len(b)
	for start < end && (b[start] == ' ' || b[start] == '\n' || b[start] == '\r' || b[start] == '\t') {
		start++
	}
	for end > start && (b[end-1] == ' ' || b[end-1] == '\n' || b[end-1] == '\r' || b[end-1] == '\t') {
		end--
	}
	return b[start:end]
}
