package internal

import (
	"os"
	"time"

	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/envkind"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/log"
	"github.com/spf13/viper"
)

var EnvConfig = Env{}

type Env struct {
	Sql     DB // read-only database
	Basic   Basic
	Redis   RedisConfig
	Auth    AuthConfig
	AuthSql AuthDB // read-only connection to the auth tables (primary database, schema mosavi_user / other_user)
}

type Basic struct {
	Env             string
	Token           string
	TimeOut         int64
	DBMaxRetries    int
	DBRetryInterval int64
	ENVFilePath     string
	SlackUrl        string
	GetEnvToken     string
	// SkipIdentityStats turns off writing the daily identity statistics tables. Only requests that passed signature
	// verification are counted. Default false (statistics on).
	SkipIdentityStats bool
	// MaxBodyBytes is the largest request body (bytes) the gateway reads to verify a signature; a longer body is
	// answered with 413 before it is parsed. DefaultMaxBodyBytes when unset or <= 0.
	MaxBodyBytes int64
	// MaxSignaturesPerPubkey is how many one-time signatures (state-changing requests, WebSocket handshakes) of one
	// public key the in-memory replay cache holds at a time, i.e. within a timestamp window; beyond it that key gets
	// 429. Used only without Redis. DefaultMaxSignaturesPerPubkey when unset or <= 0.
	MaxSignaturesPerPubkey int
	// LogLevel is the level of the gateway's own log lines: debug, info, warn or error. Default info. The
	// environment variable LOG_LEVEL, when set, takes precedence. It does not change Caddy's own log, whose level is
	// set in the logging section of the Caddy config.
	LogLevel string
	// LogFormat is the format of the gateway's own log lines: json (default) or console (local development).
	LogFormat string
}

// DefaultMaxSignaturesPerPubkey is the per-key limit of the in-memory replay cache when [basic]
// MaxSignaturesPerPubkey is not set: 1000 within a window (60 s + 5 s with the sample TimeOut), about 15 requests per
// second sustained, far above what the app sends.
const DefaultMaxSignaturesPerPubkey = 1000

// SignaturesPerPubkeyLimit returns the per-key limit of the in-memory replay cache.
func (b *Basic) SignaturesPerPubkeyLimit() int {
	if b.MaxSignaturesPerPubkey > 0 {
		return b.MaxSignaturesPerPubkey
	}
	return DefaultMaxSignaturesPerPubkey
}

// DefaultMaxBodyBytes is the body limit used when [basic] MaxBodyBytes is not set: 8 MiB, several times the largest
// request body the app sends (a group member list with its encrypted keys).
const DefaultMaxBodyBytes int64 = 8 << 20

// BodyLimit returns the largest request body the gateway reads to verify a signature.
func (b *Basic) BodyLimit() int64 {
	if b.MaxBodyBytes > 0 {
		return b.MaxBodyBytes
	}
	return DefaultMaxBodyBytes
}

func (b *Basic) IsRelease() bool {
	return b.Env == "release"
}

// Kind returns the kind of the current environment (dev/stage/pre/prod), independent of the brand code.
func (b *Basic) Kind() envkind.Kind {
	return envkind.Parse(b.Env)
}

// IsProd reports whether this is a production environment, covering every brand such as acme-prod / other-prod.
func (b *Basic) IsProd() bool {
	return b.Kind() == envkind.KindProd
}

// IsPre reports whether this is a pre-release environment.
func (b *Basic) IsPre() bool {
	return b.Kind() == envkind.KindPre
}

// IsStage reports whether this is a staging environment.
func (b *Basic) IsStage() bool {
	return b.Kind() == envkind.KindStage
}

type DB struct {
	Host     string
	User     string
	Password string
	Name     string
	Path     string
	Port     uint
	SSLMode  string
	Timezone string
}

// AuthConfig configures login credential verification and session checks at the gateway.
// When Enabled is true the JWT flow applies to every client; when false only the request signature is checked.
type AuthConfig struct {
	Enabled bool
	// SessionCacheTTLSec is the session cache validity (seconds); 5 when not configured (provisional value).
	SessionCacheTTLSec int
	// StaleOnErrorSec is how long (seconds) a cache entry may be used during a DB failure; 60 when not configured.
	StaleOnErrorSec int
}

const (
	defaultSessionCacheTTLSec = 5
	defaultStaleOnErrorSec    = 60
)

// SessionCacheTTL returns the session cache validity; the default is used when not configured or <= 0.
func (a AuthConfig) SessionCacheTTL() time.Duration {
	if a.SessionCacheTTLSec > 0 {
		return time.Duration(a.SessionCacheTTLSec) * time.Second
	}
	return defaultSessionCacheTTLSec * time.Second
}

// StaleOnError returns how long a cache entry may be used during a DB failure; the default is used when not configured or <= 0.
func (a AuthConfig) StaleOnError() time.Duration {
	if a.StaleOnErrorSec > 0 {
		return time.Duration(a.StaleOnErrorSec) * time.Second
	}
	return defaultStaleOnErrorSec * time.Second
}

// AuthDB is the read-only connection to the auth tables. Same connection parameters as DB, plus a connection pool limit.
type AuthDB struct {
	DB           `mapstructure:",squash"`
	MaxOpenConns int // 20 when not configured
}

// RedisConfig describes the Redis connection parameters used for user activity records.
// When Addr is empty the whole module is skipped (no-track mode) and gateway startup is not blocked.
type RedisConfig struct {
	Addr     string
	Password string
	DB       int
	TLS      bool
	PoolSize int
}

func init() {
	viper.SetConfigName("env")
	viper.SetConfigType("toml")
	viper.AddConfigPath(".")
	viper.AddConfigPath("./../")
	viper.AddConfigPath("./../../")
	viper.AddConfigPath("./../../../")
}

// NewEnv reads env.toml into EnvConfig and applies the log settings. The gateway cannot run without it: a missing
// or unreadable file ends the process.
func NewEnv() Env {
	if err := viper.ReadInConfig(); err != nil {
		log.Fatalf("cannot read env.toml: %s", log.SafeErr(err))
	}
	if err := viper.Unmarshal(&EnvConfig); err != nil {
		log.Fatalf("cannot decode env.toml: %s", log.SafeErr(err))
	}
	applyLogSettings(EnvConfig.Basic)
	return EnvConfig
}

// logLevelEnv is the environment variable that overrides [basic] LogLevel.
const logLevelEnv = "LOG_LEVEL"

// applyLogSettings sets the level and format of the gateway's log from [basic] LogLevel / LogFormat and LOG_LEVEL.
// NewEnv runs at start-up and again whenever Caddy loads its config, so the effective settings are logged only when
// they change.
func applyLogSettings(b Basic) {
	level := b.LogLevel
	if v := os.Getenv(logLevelEnv); v != "" {
		level = v
	}
	changed, err := log.Configure(level, b.LogFormat)
	if err != nil {
		log.Warnf("log settings: %v; using the default", err)
	}
	if changed {
		lvl, format := log.Settings()
		log.Infof("log settings applied: level=%s format=%s", lvl, format)
	}
}
