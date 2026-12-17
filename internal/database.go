package internal

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/log"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
	"gorm.io/gorm/schema"
)

var (
	WriteDB *gorm.DB // write database connection
)

// InitDB opens the connection to the gateway's own database. The gateway does not start without it.
func InitDB() {
	envConfig := NewEnv()

	db, err := openDB(envConfig.Sql, "write", logger.Info, false)
	if err != nil {
		log.Fatalf("write database connection failed: %s", log.SafeErr(redactPasswordErr(err, envConfig.Sql.Password)))
	}
	WriteDB = db
}

// OpenAuthDB opens the read-only connection to the auth tables. Every request with a JWT may query it, so its
// statements are never traced, only slow statements and failures; prepared statements reduce parsing overhead.
// The returned error is not logged here: the caller retries and logs it (sanitise it with log.SafeErr).
func OpenAuthDB(config DB) (*gorm.DB, error) {
	db, err := openDB(config, "auth", logger.Warn, true)
	if err != nil {
		return nil, redactPasswordErr(err, config.Password)
	}
	return db, nil
}

// openDB opens a connection. gormLevel limits what gorm reports to the gateway log (see gormLogger): logger.Info
// traces every statement at DEBUG, logger.Warn only slow statements (WARN) and failed ones (DEBUG).
func openDB(config DB, role string, gormLevel logger.LogLevel, prepareStmt bool) (*gorm.DB, error) {
	dsn := buildDSN(config)

	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{
		DisableForeignKeyConstraintWhenMigrating: true,
		NamingStrategy: schema.NamingStrategy{
			SingularTable: true,
		},
		QueryFields: true,
		PrepareStmt: prepareStmt,
		// Statements are logged with placeholders, never with bound values (redactLogger.ParamsFilter)
		Logger: newRedactLogger(newGormLogger(gormLevel), config.Password),
	})
	if err != nil {
		return nil, err
	}

	log.Infof("%s database connected (schema %q)", role, config.Path)
	return db, nil
}

// redactPasswordErr wraps err so that its text never contains the plaintext password; errors.As / errors.Is still
// see the driver error inside (log.SafeErr reduces a connect error to its SQLSTATE or network operation).
func redactPasswordErr(err error, password string) error {
	if err == nil {
		return nil
	}
	return &redactedError{err: err, password: password}
}

type redactedError struct {
	err      error
	password string
}

func (e *redactedError) Error() string { return redactPassword(e.err.Error(), e.password) }

func (e *redactedError) Unwrap() error { return e.err }

// buildDSN builds the PostgreSQL connection string. User name, password, etc. are escaped with net/url,
// so a password containing characters such as <, >, ^, @ or / is still parsed correctly
func buildDSN(config DB) string {
	query := url.Values{}
	query.Set("sslmode", config.SSLMode)
	query.Set("timezone", config.Timezone)
	if config.Path != "" {
		query.Set("search_path", config.Path)
	}

	dsn := url.URL{
		Scheme:   "postgres",
		User:     url.UserPassword(config.User, config.Password),
		Host:     fmt.Sprintf("%s:%d", config.Host, config.Port),
		Path:     "/" + config.Name,
		RawQuery: query.Encode(),
	}
	return dsn.String()
}

const redactedPassword = "xxxxxx"

// redactPassword replaces the plaintext password and its URL-escaped form in the string with xxxxxx
func redactPassword(s, password string) string {
	if password == "" {
		return s
	}
	escaped := strings.TrimPrefix(url.UserPassword("", password).String(), ":")
	return strings.NewReplacer(password, redactedPassword, escaped, redactedPassword).Replace(s)
}

// redactLogger wraps the gorm logger and removes the password from messages before output.
// On a connection failure gorm prints the driver error as is, and the driver error may contain the plaintext password
type redactLogger struct {
	logger.Interface
	password string
}

func newRedactLogger(inner logger.Interface, password string) logger.Interface {
	return &redactLogger{Interface: inner, password: password}
}

func (l *redactLogger) LogMode(level logger.LogLevel) logger.Interface {
	return newRedactLogger(l.Interface.LogMode(level), l.password)
}

// ParamsFilter makes gorm print statements with placeholders instead of the bound values (user data).
// gorm looks for this method on the logger it was given, so the wrapper has to provide it itself:
// ParameterizedQueries on the wrapped logger alone is not seen through the wrapper.
func (l *redactLogger) ParamsFilter(ctx context.Context, sql string, params ...interface{}) (string, []interface{}) {
	return sql, nil
}

func (l *redactLogger) Info(ctx context.Context, msg string, args ...interface{}) {
	l.Interface.Info(ctx, "%s", l.redact(msg, args))
}

func (l *redactLogger) Warn(ctx context.Context, msg string, args ...interface{}) {
	l.Interface.Warn(ctx, "%s", l.redact(msg, args))
}

func (l *redactLogger) Error(ctx context.Context, msg string, args ...interface{}) {
	l.Interface.Error(ctx, "%s", l.redact(msg, args))
}

func (l *redactLogger) Trace(ctx context.Context, begin time.Time, fc func() (string, int64), err error) {
	// Replace only when the password is really present, so that error types such as gorm.ErrRecordNotFound are kept for errors.Is
	if err != nil {
		if redacted := redactPassword(err.Error(), l.password); redacted != err.Error() {
			err = errors.New(redacted)
		}
	}
	l.Interface.Trace(ctx, begin, fc, err)
}

func (l *redactLogger) redact(msg string, args []interface{}) string {
	return redactPassword(fmt.Sprintf(msg, args...), l.password)
}
