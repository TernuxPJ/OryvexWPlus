package main

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// UserSettings holds all persistent pro/advanced OryvexW+ configuration.
type UserSettings struct {
	// Core & Routing
	Mode     string `json:"mode"`     // "cfon", "warp", "gool"
	Country  string `json:"country"`  // ISO-2 Psiphon exit country
	Bind     string `json:"bind"`     // e.g. "127.0.0.1:8086"
	DNS      string `json:"dns"`      // e.g. "1.1.1.1"
	SysProxy bool   `json:"sysProxy"` // Windows system SOCKS5 proxy
	Key      string `json:"key"`      // optional WARP+ license key

	// Scanner & Endpoint
	Scan      bool   `json:"scan"`
	IPVersion string `json:"ipVersion"` // "dual", "v4", "v6"
	MaxRTTMs  int    `json:"maxRttMs"`  // e.g. 1000
	Endpoint  string `json:"endpoint"`  // custom ip:port (empty = auto)
	MaxRounds int    `json:"maxRounds"` // failover rounds (default 5)
	TestURL   string `json:"testUrl"`   // connectivity check URL

	// Anti-DPI & Performance
	MTU            int    `json:"mtu"`            // default 1280
	Trick          string `json:"trick"`          // "auto", "t1", "t2", "t0"
	KeepAlive      int    `json:"keepAlive"`      // seconds (default 5)
	Watchdog       bool   `json:"watchdog"`       // background health probe
	PsiphonTimeout int    `json:"psiphonTimeout"` // seconds (default 90)
	Verbose        bool   `json:"verbose"`        // show debug & vtun logs
}

func defaultSettings() UserSettings {
	return UserSettings{
		Mode:           "cfon",
		Country:        "DE",
		Bind:           "127.0.0.1:8086",
		DNS:            "1.1.1.1",
		SysProxy:       false,
		Key:            "",
		Scan:           true,
		IPVersion:      "dual",
		MaxRTTMs:       1000,
		Endpoint:       "",
		MaxRounds:      5,
		TestURL:        "http://cp.cloudflare.com/generate_204",
		MTU:            1280,
		Trick:          "auto",
		KeepAlive:      5,
		Watchdog:       true,
		PsiphonTimeout: 90,
		Verbose:        false,
	}
}

func presetIranAntiDPI(base UserSettings) UserSettings {
	s := base
	s.Mode = "cfon"
	if s.Country == "" {
		s.Country = "DE"
	}
	s.Scan = true
	s.IPVersion = "v4"
	s.MaxRTTMs = 1000
	s.MaxRounds = 5
	s.MTU = 1280
	s.Trick = "auto"
	s.KeepAlive = 5
	s.Watchdog = true
	s.PsiphonTimeout = 90
	return s
}

func presetLowLatency(base UserSettings) UserSettings {
	s := base
	s.Mode = "warp"
	s.Scan = true
	s.IPVersion = "v4"
	s.MaxRTTMs = 500
	s.MaxRounds = 5
	s.MTU = 1280
	s.Trick = "t1"
	s.KeepAlive = 3
	s.Watchdog = true
	return s
}

func presetDoubleHop(base UserSettings) UserSettings {
	s := base
	s.Mode = "gool"
	s.Scan = true
	s.IPVersion = "v4"
	s.MaxRTTMs = 1000
	s.MaxRounds = 5
	s.MTU = 1280
	s.Trick = "auto"
	s.KeepAlive = 10
	s.Watchdog = true
	return s
}

func settingsFilePath(cacheDir string) string {
	return filepath.Join(cacheDir, "settings.json")
}

func loadSettings(cacheDir string) UserSettings {
	s := defaultSettings()
	data, err := os.ReadFile(settingsFilePath(cacheDir))
	if err != nil {
		return s
	}
	_ = json.Unmarshal(data, &s)
	if s.Mode == "" {
		s.Mode = "cfon"
	}
	if s.Country == "" {
		s.Country = "DE"
	}
	if s.Bind == "" {
		s.Bind = "127.0.0.1:8086"
	}
	if s.DNS == "" {
		s.DNS = "1.1.1.1"
	}
	if s.IPVersion == "" {
		s.IPVersion = "dual"
	}
	if s.MaxRTTMs <= 0 {
		s.MaxRTTMs = 1000
	}
	if s.MaxRounds <= 0 {
		s.MaxRounds = 5
	}
	if s.TestURL == "" {
		s.TestURL = "http://cp.cloudflare.com/generate_204"
	}
	if s.MTU < 1200 || s.MTU > 1500 {
		s.MTU = 1280
	}
	if s.Trick == "" {
		s.Trick = "auto"
	}
	if s.KeepAlive <= 0 {
		s.KeepAlive = 5
	}
	if s.PsiphonTimeout <= 0 {
		s.PsiphonTimeout = 90
	}
	return s
}

func saveSettings(cacheDir string, s UserSettings) error {
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(settingsFilePath(cacheDir), data, 0o600)
}
