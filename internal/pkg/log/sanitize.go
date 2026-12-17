package log

import (
	"errors"
	"fmt"
	"net"
	"regexp"

	"github.com/jackc/pgx/v5/pgconn"
	"go.uber.org/zap"
)

// SafeErr returns the text of err that may be logged. Database, Redis and HTTP driver errors can carry the
// connection user, password, host, database name, URLs with credentials and IP addresses; those are removed:
//   - a PostgreSQL connection string that cannot be parsed gives a fixed message;
//   - a failed PostgreSQL connection keeps only the SQLSTATE of the server's answer or the network operation (no
//     user, database, host name or address);
//   - any other error is passed through Scrub.
func SafeErr(err error) string {
	if err == nil {
		return "<nil>"
	}
	var parseErr *pgconn.ParseConfigError
	if errors.As(err, &parseErr) {
		return "cannot parse the database connection settings (check host, port, user, password and database)"
	}
	var connectErr *pgconn.ConnectError
	if errors.As(err, &connectErr) {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) {
			return "failed to connect to the database: SQLSTATE " + pgErr.Code
		}
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) {
			return "failed to connect to the database: host name lookup failed"
		}
		var opErr *net.OpError
		if errors.As(err, &opErr) && opErr.Err != nil {
			return "failed to connect to the database: " + opErr.Op + " " + opErr.Net + ": " + Scrub(opErr.Err.Error())
		}
		return "failed to connect to the database"
	}
	return Scrub(err.Error())
}

var (
	// scheme://user:password@host/path?query#fragment: keep scheme, host and path
	urlPattern = regexp.MustCompile(`\b([a-zA-Z][a-zA-Z0-9+.\-]*://)(?:[^/\s"'@]*@)?([^\s"'?#]*)(?:\?[^\s"']*)?(?:#[^\s"']*)?`)
	// key=value pairs of connection strings and PostgreSQL connect errors
	kvPattern = regexp.MustCompile("(?i)\\b(user|password|passwd|pwd|database|dbname|host|hostaddr|token|secret)=(\"[^\"]*\"|'[^']*'|[^\\s`'\"]+)")
	// IPv4 address with an optional port
	ipv4Pattern = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b`)
	// bracketed IPv6 address with an optional port, and bare IPv6 addresses with eight groups or a "::"
	ipv6Pattern = regexp.MustCompile(`\[[0-9a-fA-F:.]+(?:%[0-9a-zA-Z]+)?\](?::\d+)?|\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b|(?:[0-9a-fA-F]{1,4})?::(?:[0-9a-fA-F]{1,4}:){0,6}[0-9a-fA-F]{1,4}\b`)
)

// Scrub removes connection details from a message: URL credentials, query strings and fragments, key=value
// connection parameters (user, password, database, host, token, secret) and IP addresses.
func Scrub(s string) string {
	s = urlPattern.ReplaceAllString(s, "$1$2")
	s = kvPattern.ReplaceAllString(s, "$1=<masked>")
	s = ipv6Pattern.ReplaceAllString(s, "<addr>")
	s = ipv4Pattern.ReplaceAllString(s, "<addr>")
	return s
}

// Recover is deferred at the top of a goroutine or a job: it recovers a panic and logs it at ERROR with the stack,
// so that the process keeps running. what names the job.
//
//	defer log.Recover("env file update")
func Recover(what string) {
	if v := recover(); v != nil {
		logPanic(what, v)
	}
}

// Recovered logs v, a value returned by recover(), at ERROR with the stack of the panic. It must be called from
// the deferred function that recovered v.
func Recovered(what string, v any) {
	logPanic(what, v)
}

// logPanic is called directly by Recover / Recovered (the caller skip relies on that depth): the stack trace
// attached to the ERROR line starts at the deferred function (or at the runtime's panic frame for Recover) and
// goes on with the frame that panicked.
func logPanic(what string, v any) {
	cur.Load().ctx.Error("panic recovered", zap.String("in", what), zap.String("panic", Scrub(fmt.Sprint(v))))
}
