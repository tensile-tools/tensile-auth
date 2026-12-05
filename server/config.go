package server

import (
	"encoding"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
)

// EnvPrefix starts every environment variable the server reads.
const EnvPrefix = "TENSILE_AUTH_"

// envConfig names the configuration file. It is the one variable that
// maps to no key.
const envConfig = EnvPrefix + "CONFIG"

// DefaultConfigFile is where the server looks for its file when neither
// --config nor TENSILE_AUTH_CONFIG names one. A missing default file is
// not an error; a missing named file is.
const DefaultConfigFile = "/etc/tensile-auth/config.toml"

// Config is the server's configuration. Each field is one key of the TOML
// file; a nested struct is a TOML table. A field tagged secret:"true" can
// also be read from a file with the _FILE suffix, and has no plain flag,
// so the secret never appears in a process list.
type Config struct {
	// DatabaseURL is a postgres:// URL, or sqlite:///path for a single
	// node.
	DatabaseURL string `toml:"database_url" secret:"true"`
	// Origins are the app's public origins.
	Origins []string `toml:"origins"`
	// RPID is the passkey relying party ID. Default: the host of the
	// first origin.
	RPID string `toml:"rp_id"`
	// RPName is the name some authenticators show. Default: RPID.
	RPName string `toml:"rp_name"`
	// MasterKey is 32 random bytes in standard base64. It wraps every key
	// the server stores.
	MasterKey string `toml:"master_key" secret:"true"`
	// Listen is the API listener.
	Listen string `toml:"listen"`
	// OpsListen is the health and metrics listener. Never proxy it.
	OpsListen string `toml:"ops_listen"`
	// TrustedProxies are CIDRs whose X-Forwarded-For the server trusts.
	TrustedProxies []string `toml:"trusted_proxies"`
	// Preset is the preset the service, passwords, and routes are built
	// from.
	Preset string `toml:"preset"`
	// Migrate is auto, check, or off.
	Migrate         string   `toml:"migrate"`
	ShutdownTimeout Duration `toml:"shutdown_timeout"`

	Passwords  PasswordsConfig  `toml:"passwords"`
	Cache      CacheConfig      `toml:"cache"`
	RateLimits RateLimitsConfig `toml:"rate_limits"`
	Sessions   SessionsConfig   `toml:"sessions"`
	Hooks      HooksConfig      `toml:"hooks"`
	Webhooks   WebhooksConfig   `toml:"webhooks"`
	Admin      AdminConfig      `toml:"admin"`
	OAuth      OAuthConfig      `toml:"oauth"`
	Log        LogConfig        `toml:"log"`
}

// AdminConfig is the [admin] table.
type AdminConfig struct {
	// AllowedNetworks are CIDRs whose clients may reach /admin/. Empty
	// means any.
	AllowedNetworks []string `toml:"allowed_networks"`
}

// OAuthConfig is the [oauth] table. Clients and resources are arrays of
// tables, [[oauth.clients]] and [[oauth.resources]], so they come only
// from the file.
type OAuthConfig struct {
	// Enabled mounts the OAuth and OpenID Connect provider.
	Enabled bool `toml:"enabled"`
	// Issuer is the provider's URL. Default: the first origin.
	Issuer string `toml:"issuer"`
	// Interaction is the app's consent page. Default: the first origin
	// followed by /oauth/consent.
	Interaction string `toml:"interaction"`
	// DevicePage is the path of the app's device page. Default:
	// /login/device.
	DevicePage string          `toml:"device_page"`
	Clients    []OAuthClient   `toml:"clients"`
	Resources  []OAuthResource `toml:"resources"`
}

// OAuthClient is one [[oauth.clients]] table.
type OAuthClient struct {
	ID   string `toml:"id"`
	Name string `toml:"name"`
	// SecretSHA256 holds the hex SHA-256 of each valid client secret, so
	// the file holds no secret. A client without one is public.
	SecretSHA256 []string `toml:"secret_sha256"`
	RedirectURIs []string `toml:"redirect_uris"`
	Native       bool     `toml:"native"`
	// Grants are authorization_code, refresh_token, device_code, or
	// token_exchange.
	Grants     []string `toml:"grants"`
	Scopes     []string `toml:"scopes"`
	AccessTTL  Duration `toml:"access_ttl"`
	Refresh    bool     `toml:"refresh"`
	FirstParty bool     `toml:"first_party"`
}

// OAuthResource is one [[oauth.resources]] table: a protected resource,
// such as an MCP server.
type OAuthResource struct {
	URI    string   `toml:"uri"`
	Name   string   `toml:"name"`
	Scopes []string `toml:"scopes"`
}

// HooksConfig is the [hooks] table.
type HooksConfig struct {
	// URL is the app's endpoint for synchronous hooks: sign-up and
	// session scopes. Each answer must be signed.
	URL string `toml:"url"`
}

// WebhooksConfig is the [webhooks] table.
type WebhooksConfig struct {
	// URL is the app's endpoint for events, delivered after they commit.
	URL string `toml:"url"`
}

// PasswordsConfig is the [passwords] table.
type PasswordsConfig struct {
	// Enabled false serves passkeys only.
	Enabled bool `toml:"enabled"`
	// MailerURL is an smtp:// or smtps:// URL, or an https:// webhook.
	MailerURL string `toml:"mailer_url" secret:"true"`
	// AcceptBcrypt verifies bcrypt hashes imported from other products,
	// and replaces each with Argon2id on its first correct sign-in.
	AcceptBcrypt bool `toml:"accept_bcrypt"`
}

// CacheConfig is the [cache] table.
type CacheConfig struct {
	// Enabled wraps the store in cachestore, kept fresh by pgstore.Watch.
	Enabled bool `toml:"enabled"`
}

// RateLimitsConfig is the [rate_limits] table.
type RateLimitsConfig struct {
	// Backend is "postgres", "memory" for a single node, or a redis://
	// or rediss:// URL. Default: postgres on Postgres, and memory on
	// SQLite and in dev.
	Backend string `toml:"backend" secret:"true"`
}

// SessionsConfig is the [sessions] table.
type SessionsConfig struct {
	// DefaultScopes are the scopes of every session.
	DefaultScopes []string `toml:"default_scopes"`
}

// LogConfig is the [log] table.
type LogConfig struct {
	// Format is json or text.
	Format string `toml:"format"`
}

// Duration is a time.Duration written as a Go duration string, for
// example "8s", in the file, a variable, or a flag.
type Duration struct{ time.Duration }

// UnmarshalText implements encoding.TextUnmarshaler.
func (d *Duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	if err != nil {
		return fmt.Errorf("%q isn't a duration such as 8s or 1h", b)
	}
	d.Duration = v
	return nil
}

// MarshalText implements encoding.TextMarshaler.
func (d Duration) MarshalText() ([]byte, error) { return []byte(d.String()), nil }

// defaults returns the configuration before the file, the environment,
// and flags apply.
func defaults() Config {
	return Config{
		Listen:          ":8080",
		OpsListen:       ":9090",
		Preset:          "standard@1",
		Migrate:         "auto",
		ShutdownTimeout: Duration{8 * time.Second},
		Passwords:       PasswordsConfig{Enabled: true},
		Cache:           CacheConfig{Enabled: true},
		Log:             LogConfig{Format: "json"},
	}
}

// key is one configuration setting.
type key struct {
	path   string // "passwords.mailer_url"
	secret bool
	field  []int // index path into Config
}

// env is the variable that sets k, for example
// TENSILE_AUTH_PASSWORDS__MAILER_URL.
func (k key) env() string {
	return EnvPrefix + strings.ToUpper(strings.ReplaceAll(k.path, ".", "__"))
}

// flag is the flag that sets k, for example --passwords.mailer-url, or
// --master-key-file for a secret.
func (k key) flag() string {
	name := strings.ReplaceAll(k.path, "_", "-")
	if k.secret {
		name += "-file"
	}
	return name
}

// keys lists every setting, in the order of Config's fields.
func keys() []key {
	var out []key
	var walk func(t reflect.Type, prefix string, index []int)
	walk = func(t reflect.Type, prefix string, index []int) {
		for i := range t.NumField() {
			f := t.Field(i)
			idx := append(slices.Clone(index), i)
			name := prefix + f.Tag.Get("toml")
			if f.Type.Kind() == reflect.Slice && f.Type.Elem().Kind() == reflect.Struct {
				continue // an array of tables, from the file only
			}
			if f.Type.Kind() == reflect.Struct && f.Type != reflect.TypeFor[Duration]() {
				walk(f.Type, name+".", idx)
				continue
			}
			out = append(out, key{path: name, secret: f.Tag.Get("secret") == "true", field: idx})
		}
	}
	walk(reflect.TypeFor[Config](), "", nil)
	return out
}

// set parses s into k's field of c.
func (k key) set(c *Config, s string) error {
	v := reflect.ValueOf(c).Elem().FieldByIndex(k.field)
	if u, ok := v.Addr().Interface().(encoding.TextUnmarshaler); ok {
		return u.UnmarshalText([]byte(s))
	}
	switch v.Kind() { //nolint:exhaustive // Config uses only these kinds; keysAreSettable checks it
	case reflect.String:
		v.SetString(s)
	case reflect.Bool:
		b, err := strconv.ParseBool(s)
		if err != nil {
			return fmt.Errorf("%q isn't true or false", s)
		}
		v.SetBool(b)
	case reflect.Slice:
		var list []string
		for part := range strings.SplitSeq(s, ",") {
			if part = strings.TrimSpace(part); part != "" {
				list = append(list, part)
			}
		}
		v.Set(reflect.ValueOf(list))
	default:
		return fmt.Errorf("unsupported kind %s", v.Kind())
	}
	return nil
}

// sources are where Load reads settings from.
type sources struct {
	args     []string
	environ  []string
	readFile func(string) ([]byte, error)
}

// Load reads the configuration from defaults, then the TOML file, then the
// environment, then flags, each overriding the one before. It returns the
// arguments left after the flags, and every error it found joined, so an
// operator sees all of them at once.
func load(base Config, src sources) (Config, []string, error) {
	cfg := base
	all := keys()
	var errs []error

	// Flags first, to learn --config, but they apply last.
	flags := flag.NewFlagSet("tensile-auth-server", flag.ContinueOnError)
	flags.SetOutput(discard{})
	configFile := flags.String("config", "", "the TOML configuration file")
	flagged := map[string]string{}
	for _, k := range all {
		flags.Func(k.flag(), "sets "+k.path, func(s string) error { flagged[k.path] = s; return nil })
	}
	if err := flags.Parse(src.args); err != nil {
		return cfg, nil, fmt.Errorf("flags: %w", err)
	}

	env := map[string]string{}
	for _, kv := range src.environ {
		if name, val, ok := strings.Cut(kv, "="); ok && strings.HasPrefix(name, EnvPrefix) {
			env[name] = val
		}
	}

	path, named := *configFile, *configFile != ""
	if !named {
		path, named = env[envConfig], env[envConfig] != ""
	}
	if path == "" {
		path = DefaultConfigFile
	}
	if err := decodeFile(&cfg, path, named, src.readFile); err != nil {
		errs = append(errs, err)
	}

	errs = append(errs, applyEnv(&cfg, all, env, src.readFile)...)

	for _, k := range all {
		s, ok := flagged[k.path]
		if !ok {
			continue
		}
		if k.secret {
			b, err := src.readFile(s)
			if err != nil {
				errs = append(errs, fmt.Errorf("--%s: reading %s: %w", k.flag(), s, err))
				continue
			}
			s = trimSecret(b)
		}
		if err := k.set(&cfg, s); err != nil {
			errs = append(errs, fmt.Errorf("--%s: %w", k.flag(), err))
		}
	}
	return cfg, flags.Args(), errors.Join(errs...)
}

// decodeFile reads the TOML file at path into cfg. An unknown key is an
// error. A missing file is an error only when it was named.
func decodeFile(cfg *Config, path string, named bool, readFile func(string) ([]byte, error)) error {
	b, err := readFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist) && !named:
		return nil
	case err != nil:
		return fmt.Errorf("config file %s: %w", path, err)
	}
	md, err := toml.Decode(string(b), cfg)
	if err != nil {
		return fmt.Errorf("config file %s: %w", path, err)
	}
	var errs []error
	for _, k := range md.Undecoded() {
		errs = append(errs, fmt.Errorf("config file %s: unknown key %q; remove it or check its spelling", path, k.String()))
	}
	return errors.Join(errs...)
}

// applyEnv sets cfg from TENSILE_AUTH_ variables. A variable that matches
// no key is an error, so a misspelled one stops the server instead of
// being ignored.
func applyEnv(cfg *Config, all []key, env map[string]string, readFile func(string) ([]byte, error)) []error {
	var errs []error
	known := map[string]bool{envConfig: true}
	for _, k := range all {
		name := k.env()
		known[name] = true
		plain, hasPlain := env[name]
		file, hasFile := env[name+"_FILE"]
		if k.secret {
			known[name+"_FILE"] = true
		}
		switch {
		case hasPlain && hasFile && k.secret:
			errs = append(errs, fmt.Errorf("%s and %s_FILE are both set; set one", name, name))
			continue
		case hasFile && k.secret:
			b, err := readFile(file)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s_FILE: reading %s: %w", name, file, err))
				continue
			}
			plain, hasPlain = trimSecret(b), true
		}
		if !hasPlain {
			continue
		}
		if err := k.set(cfg, plain); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
		}
	}
	var unknown []string
	for name := range env {
		if !known[name] {
			unknown = append(unknown, name)
		}
	}
	slices.Sort(unknown)
	for _, name := range unknown {
		errs = append(errs, fmt.Errorf("%s matches no setting; remove it or check its spelling", name))
	}
	return errs
}

// trimSecret drops the line break that editors and echo add to a secret
// file.
func trimSecret(b []byte) string { return strings.TrimRight(string(b), "\r\n") }

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }
