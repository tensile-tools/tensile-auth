package server

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"

	"tensile.tools/auth/internal/seal"
	"tensile.tools/auth/preset"
)

// mode is how the server runs.
type mode int

const (
	modeServe mode = iota // serve, check, and migrate
	modeDev               // dev: an in-memory store on localhost
)

// The rate-limit backends that aren't URLs.
const (
	backendPostgres = "postgres"
	backendMemory   = "memory"
)

// resolve fills the settings whose default depends on others: rp_id from
// the first origin, and rp_name from rp_id.
func resolve(cfg *Config) {
	if cfg.RPID == "" && len(cfg.Origins) > 0 {
		if u, err := url.Parse(cfg.Origins[0]); err == nil {
			cfg.RPID = u.Hostname()
		}
	}
	if cfg.RPName == "" {
		cfg.RPName = cfg.RPID
	}
	resolveOAuth(cfg)
	if cfg.RateLimits.Backend == "" {
		cfg.RateLimits.Backend = backendPostgres
		if kind, err := databaseKind(cfg.DatabaseURL); err != nil || kind != dbPostgres {
			cfg.RateLimits.Backend = backendMemory
		}
	}
}

// validate returns every configuration refusal, each naming the setting
// and the fix. Checks that need the database, the built routes, or the
// master key's check value run later, in open.
func validate(cfg *Config, m mode, uid int) error {
	var errs []error
	if uid == 0 {
		errs = append(errs, errors.New("the server runs as root (UID 0): run it as an unprivileged user, for example UID 65532"))
	}
	errs = append(errs, checkOrigins(cfg, m)...)
	errs = append(errs, checkDatabase(cfg, m)...)
	errs = append(errs, checkMasterKey(cfg.MasterKey, m != modeDev)...)
	errs = append(errs, checkPasswords(cfg, m)...)
	for _, l := range []struct{ name, addr string }{{"listen", cfg.Listen}, {"ops_listen", cfg.OpsListen}} {
		if _, _, err := net.SplitHostPort(l.addr); err != nil {
			errs = append(errs, fmt.Errorf("%s %q isn't host:port, for example :8080", l.name, l.addr))
		}
	}
	if cfg.Listen == cfg.OpsListen && !strings.HasSuffix(cfg.Listen, ":0") {
		errs = append(errs, errors.New("listen and ops_listen are the same address: the ops port must stay apart from the API, so the app's proxy never exposes it"))
	}
	for _, p := range cfg.TrustedProxies {
		if _, err := netip.ParsePrefix(p); err != nil {
			errs = append(errs, fmt.Errorf("trusted_proxies: %q isn't a CIDR such as 10.0.0.0/8", p))
		}
	}
	switch cfg.Migrate {
	case "auto", "check", "off":
	default:
		errs = append(errs, fmt.Errorf("migrate %q isn't auto, check, or off", cfg.Migrate))
	}
	if cfg.ShutdownTimeout.Duration <= 0 {
		errs = append(errs, errors.New("shutdown_timeout must be positive, for example 8s"))
	}
	switch cfg.Log.Format {
	case "json", "text":
	default:
		errs = append(errs, fmt.Errorf("log.format %q isn't json or text", cfg.Log.Format))
	}
	errs = append(errs, checkIntegrations(cfg, m)...)
	if strings.ContainsAny(strings.Join(cfg.Sessions.DefaultScopes, ""), " \t\r\n") {
		errs = append(errs, errors.New("sessions.default_scopes: a scope can't contain white space"))
	}
	return errors.Join(errs...)
}

func checkOrigins(cfg *Config, m mode) []error {
	if len(cfg.Origins) == 0 {
		return []error{errors.New("origins is missing: set TENSILE_AUTH_ORIGINS to the app's public origins, for example https://app.example.com")}
	}
	var errs []error
	for _, o := range cfg.Origins {
		u, err := parseOrigin(o)
		switch {
		case err != nil:
			errs = append(errs, err)
			continue
		case m == modeDev && !isLocalhost(u.Hostname()):
			errs = append(errs, fmt.Errorf("dev serves localhost only, but origin %s isn't localhost: use serve with a database for any other origin", o))
		case u.Scheme == "http" && !isLocalhost(u.Hostname()):
			errs = append(errs, fmt.Errorf("origin %s uses http://: passkeys and Secure cookies need https:// outside localhost", o))
		case u.Scheme != "http" && u.Scheme != "https":
			errs = append(errs, fmt.Errorf("origin %s must use https://", o))
		}
		if h := u.Hostname(); cfg.RPID != "" && h != cfg.RPID && !strings.HasSuffix(h, "."+cfg.RPID) {
			errs = append(errs, fmt.Errorf("rp_id %q isn't the host of origin %s or a suffix of it: set rp_id to %q or a parent domain of it", cfg.RPID, o, h))
		}
	}
	return append(errs, checkRPID(cfg.RPID)...)
}

// checkRPID refuses a relying party ID without a dot outside localhost.
// A bare top-level domain such as "com" would let every site under it
// claim the app's passkeys. The browser refuses public suffixes such as
// "github.io" itself.
func checkRPID(rp string) []error {
	if rp != "" && !isLocalhost(rp) && !strings.Contains(rp, ".") {
		return []error{fmt.Errorf("rp_id %q isn't a registrable domain: use the app's host, for example app.example.com", rp)}
	}
	return nil
}

func checkDatabase(cfg *Config, m mode) []error {
	if m == modeDev {
		if cfg.DatabaseURL != "" {
			return []error{errors.New("dev keeps everything in memory, but database_url is set: unset it, or run serve")}
		}
		return nil
	}
	if cfg.DatabaseURL == "" {
		return []error{errors.New("database_url is missing: set TENSILE_AUTH_DATABASE_URL to a postgres:// URL, or sqlite:///path for a single node")}
	}
	kind, err := databaseKind(cfg.DatabaseURL)
	if err != nil {
		return []error{err}
	}
	var errs []error
	switch b := cfg.RateLimits.Backend; {
	case b == backendPostgres && kind != dbPostgres:
		errs = append(errs, errors.New("rate_limits.backend is postgres, but the database isn't: set rate_limits.backend to memory for a single node"))
	case b == backendMemory && kind == dbPostgres:
		errs = append(errs, errors.New("rate_limits.backend is memory on Postgres: replicas wouldn't share counters; use postgres or a redis:// URL"))
	case b == backendPostgres, b == backendMemory:
	case strings.HasPrefix(b, "redis://"), strings.HasPrefix(b, "rediss://"):
	default:
		errs = append(errs, errors.New("rate_limits.backend isn't postgres, memory, or a redis:// URL"))
	}
	return errs
}

// parseOrigin parses an origin: a scheme and a host, with no path,
// query, or fragment.
func parseOrigin(o string) (*url.URL, error) {
	u, err := url.Parse(o)
	if err != nil || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("origin %q isn't a scheme and host such as https://app.example.com", o)
	}
	return u, nil
}

type dbKind int

const (
	dbPostgres dbKind = iota + 1
	dbSQLite
)

// databaseKind reads the scheme of a database URL. The error never quotes
// the URL, which can hold a password.
func databaseKind(s string) (dbKind, error) {
	scheme, rest, ok := strings.Cut(s, "://")
	switch {
	case ok && (scheme == "postgres" || scheme == "postgresql"):
		return dbPostgres, nil
	case ok && scheme == "sqlite" && strings.HasPrefix(rest, "/") && len(rest) > 1:
		return dbSQLite, nil
	case ok && scheme == "sqlite":
		return 0, errors.New("database_url: a SQLite URL needs an absolute path, for example sqlite:///var/lib/tensile-auth/auth.db")
	}
	return 0, errors.New("database_url isn't a postgres:// URL or a sqlite:///path URL")
}

// checkMasterKey checks the key's form. Whether it opens the stored check
// value is checked once the database is open.
func checkMasterKey(s string, required bool) []error {
	if s == "" {
		if required {
			return []error{errors.New("master_key is missing: set TENSILE_AUTH_MASTER_KEY_FILE to a file holding 32 random bytes in base64, " +
				"for example the output of openssl rand -base64 32")}
		}
		return nil
	}
	if _, err := parseMasterKey(s); err != nil {
		return []error{err}
	}
	return nil
}

// parseMasterKey decodes a master key. The error never quotes the key.
func parseMasterKey(s string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != seal.KeySize {
		return nil, fmt.Errorf("master_key isn't %d bytes in standard base64: generate one with openssl rand -base64 32", seal.KeySize)
	}
	return b, nil
}

func checkPasswords(cfg *Config, m mode) []error {
	p, err := preset.Get(preset.Name(cfg.Preset))
	if err != nil {
		return []error{fmt.Errorf("preset: %w", err)}
	}
	var errs []error
	switch {
	case cfg.Passwords.Enabled && !p.Passwords:
		errs = append(errs, fmt.Errorf("preset %s has no passwords, but passwords.enabled is true: set passwords.enabled to false", p.Name))
	case !cfg.Passwords.Enabled && p.Passwords:
		errs = append(errs, fmt.Errorf("preset %s has passwords, but passwords.enabled is false: set preset to passkey-only@1", p.Name))
	}
	if !cfg.Passwords.Enabled {
		return errs
	}
	if cfg.Passwords.MailerURL == "" {
		if m != modeDev {
			errs = append(errs, errors.New("passwords are on without passwords.mailer_url: set it to an smtp://, smtps://, or https:// URL, "+
				"or set passwords.enabled to false"))
		}
		return errs
	}
	return append(errs, checkMailerURL(cfg.Passwords.MailerURL)...)
}

// checkMailerURL checks the mailer's scheme. The error never quotes the
// URL, which can hold a password.
func checkMailerURL(s string) []error {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return []error{errors.New("passwords.mailer_url isn't a URL such as smtps://user:pass@smtp.example.com or https://app.example.com/hooks/mail")}
	}
	switch u.Scheme {
	case "smtp", "smtps", "https":
		return nil
	case "http":
		if isLoopback(u.Hostname()) {
			return nil
		}
		return []error{errors.New("passwords.mailer_url uses http:// outside loopback: use https://")}
	}
	return []error{fmt.Errorf("passwords.mailer_url scheme %q isn't smtp, smtps, or https", u.Scheme)}
}

// checkIntegrations checks the settings for the OAuth provider, the
// admin API, hooks, and webhooks.
func checkIntegrations(cfg *Config, m mode) []error {
	errs := checkOAuth(cfg, m)
	for _, n := range cfg.Admin.AllowedNetworks {
		if _, err := netip.ParsePrefix(n); err != nil {
			errs = append(errs, fmt.Errorf("admin.allowed_networks: %q isn't a CIDR such as 10.0.0.0/8", n))
		}
	}
	for _, h := range []struct{ name, url string }{{"hooks.url", cfg.Hooks.URL}, {"webhooks.url", cfg.Webhooks.URL}} {
		errs = append(errs, checkAppURL(h.name, h.url, m)...)
	}
	return errs
}

// checkAppURL checks hooks.url or webhooks.url: https, or http on
// loopback, and only on a database, where the signing secret lives.
func checkAppURL(name, raw string, m mode) []error {
	if raw == "" {
		return nil
	}
	if m == modeDev {
		return []error{fmt.Errorf("%s is set, but dev has no signing secret: unset it, or run serve with a database", name)}
	}
	u, err := url.Parse(raw)
	switch {
	case err != nil || u.Host == "" || u.User != nil:
		return []error{fmt.Errorf("%s isn't a URL such as https://app.example.com/hooks/auth", name)}
	case u.Scheme == "https":
		return nil
	case u.Scheme == "http" && isLoopback(u.Hostname()):
		return nil
	case u.Scheme == "http":
		return []error{fmt.Errorf("%s uses http:// outside loopback: use https://", name)}
	}
	return []error{fmt.Errorf("%s must use https://", name)}
}

func isLocalhost(host string) bool {
	return host == "localhost" || strings.HasSuffix(host, ".localhost") || isLoopback(host)
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.IsLoopback()
}
