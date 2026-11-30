package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/andaru-project/addons/haproxy/acl"
)

// Settings are the add-on's settings, one JSON file per top-level property in /run/andaru/settings.
type Settings struct {
	Frontends []Frontend
	HTTPRules []Rule
	TCPRules  []Rule
	Backends  []Backend
	General   General
}

type Frontend struct {
	Name            string        `json:"name"`
	Type            string        `json:"type"` // http, https, tcp or tcp-tls
	Shared          bool          `json:"shared,omitempty"`
	Primary         string        `json:"primary,omitempty"`
	Binds           []Bind        `json:"binds,omitempty"`
	Certificates    []Certificate `json:"certificates,omitempty"`
	TLSProfile      string        `json:"tlsProfile,omitempty"`
	HSTS            bool          `json:"hsts,omitempty"`
	HSTSMaxAge      int           `json:"hstsMaxAge,omitempty"`
	HTTP2           bool          `json:"http2,omitempty"`
	RedirectToHTTPS bool          `json:"redirectToHttps,omitempty"`
	ForwardedFor    bool          `json:"forwardedFor,omitempty"`
	DefaultBackend  string        `json:"defaultBackend,omitempty"`
	TimeoutClient   int           `json:"timeoutClient,omitempty"` // seconds
	Custom          string        `json:"custom,omitempty"`
	BindOptions     string        `json:"bindOptions,omitempty"`
	TLSOptions      string        `json:"tlsOptions,omitempty"`
}

type Bind struct {
	Address string `json:"address"`
	Port    int    `json:"port"`
	Custom  string `json:"custom,omitempty"`
}

type Certificate struct {
	Certificate CertificateRef `json:"certificate"`
	Custom      string         `json:"custom,omitempty"`
}

// CertificateRef is what Andaru writes for a certificate-reference: the certificate's ID and its files' container
// paths.
type CertificateRef struct {
	ID     string `json:"id"`
	Cert   string `json:"cert"`
	Key    string `json:"key"`
	Bundle string `json:"bundle"`
}

type Rule struct {
	Name        string          `json:"name"`
	Frontend    string          `json:"frontend"`
	Conditions  []acl.Condition `json:"conditions,omitempty"`
	Action      string          `json:"action"` // useBackend, deny, redirect, setHeader, allow or custom
	Backend     string          `json:"backend,omitempty"`
	Status      int             `json:"status,omitempty"`
	Location    string          `json:"location,omitempty"`
	Code        int             `json:"code,omitempty"`
	HeaderName  string          `json:"headerName,omitempty"`
	HeaderValue string          `json:"headerValue,omitempty"`
	Custom      string          `json:"custom,omitempty"`
}

type Backend struct {
	Name          string   `json:"name"`
	Mode          string   `json:"mode"`
	Balance       string   `json:"balance,omitempty"`
	Servers       []Server `json:"servers,omitempty"`
	HealthCheck   string   `json:"healthCheck,omitempty"` // none, tcp or http
	CheckPath     string   `json:"checkPath,omitempty"`
	ExpectStatus  int      `json:"expectStatus,omitempty"`
	Stickiness    string   `json:"stickiness,omitempty"` // none, cookie or source
	Custom        string   `json:"custom,omitempty"`
	ServerOptions string   `json:"serverOptions,omitempty"`
}

type Server struct {
	Name      string `json:"name"`
	Address   string `json:"address"`
	Port      int    `json:"port"`
	Weight    *int   `json:"weight,omitempty"`
	Backup    bool   `json:"backup,omitempty"`
	TLS       string `json:"tls,omitempty"` // "", verify or no-verify
	SendProxy bool   `json:"sendProxy,omitempty"`
	Custom    string `json:"custom,omitempty"`
}

type General struct {
	TimeoutConnect int    `json:"timeoutConnect,omitempty"` // seconds
	TimeoutClient  int    `json:"timeoutClient,omitempty"`
	TimeoutServer  int    `json:"timeoutServer,omitempty"`
	MaxConnections int    `json:"maxConnections,omitempty"`
	LogLevel       string `json:"logLevel,omitempty"`
	TLSProfile     string `json:"tlsProfile,omitempty"`
	CustomGlobal   string `json:"customGlobal,omitempty"`
	CustomDefaults string `json:"customDefaults,omitempty"`
}

// LoadSettings reads the settings files in dir. A missing file is an empty setting.
func LoadSettings(dir string) (Settings, error) {
	var s Settings
	for name, v := range map[string]any{
		"frontends.json": &s.Frontends, "httpRules.json": &s.HTTPRules, "tcpRules.json": &s.TCPRules,
		"backends.json": &s.Backends, "general.json": &s.General,
	} {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return s, err
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(v); err != nil {
			return s, fmt.Errorf("%s: %w", name, err)
		}
	}
	return s, nil
}
