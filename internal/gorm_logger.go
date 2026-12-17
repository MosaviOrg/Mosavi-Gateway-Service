package internal

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/log"
	"gorm.io/gorm/logger"
)

const (
	// gormSlowThreshold: statements slower than this are logged at WARN.
	gormSlowThreshold = 200 * time.Millisecond
	// gormMaxSQL: logged statements are cut to this many bytes.
	gormMaxSQL = 500
)

// gormLogger sends gorm's output to the gateway log (JSON on stderr, the configured level):
//   - every statement at DEBUG (only when the gorm level is logger.Info);
//   - slow statements at WARN;
//   - failed statements at DEBUG: the caller handles the error and logs it once (record-not-found and cancelled
//     statements are not logged);
//   - gorm's own messages at their level, except "failed to initialize database", which gorm.Open also returns and
//     the caller logs (DEBUG).
//
// Statements carry placeholders, never bound values: it is always wrapped in redactLogger, whose ParamsFilter drops
// the values. Error texts go through log.SafeErr.
type gormLogger struct {
	level logger.LogLevel
}

func newGormLogger(level logger.LogLevel) logger.Interface {
	return gormLogger{level: level}
}

func (l gormLogger) LogMode(level logger.LogLevel) logger.Interface {
	l.level = level
	return l
}

func (l gormLogger) Info(_ context.Context, msg string, args ...interface{}) {
	if l.level >= logger.Info {
		log.Logw(log.DebugLevel, "gorm: "+log.Scrub(fmt.Sprintf(msg, args...)), "source", gormCaller())
	}
}

func (l gormLogger) Warn(_ context.Context, msg string, args ...interface{}) {
	if l.level >= logger.Warn {
		log.Logw(log.WarnLevel, "gorm: "+log.Scrub(fmt.Sprintf(msg, args...)), "source", gormCaller())
	}
}

func (l gormLogger) Error(_ context.Context, msg string, args ...interface{}) {
	if l.level < logger.Error {
		return
	}
	text := log.Scrub(fmt.Sprintf(msg, args...))
	lvl := log.ErrorLevel
	if strings.HasPrefix(text, "failed to initialize database") {
		lvl = log.DebugLevel
	}
	log.Logw(lvl, "gorm: "+text, "source", gormCaller())
}

func (l gormLogger) Trace(_ context.Context, begin time.Time, fc func() (string, int64), err error) {
	if l.level <= logger.Silent {
		return
	}
	elapsed := time.Since(begin)
	switch {
	case err != nil && l.level >= logger.Error:
		if errors.Is(err, logger.ErrRecordNotFound) || errors.Is(err, context.Canceled) || !log.Enabled(log.DebugLevel) {
			return
		}
		sql, rows := fc()
		log.Logw(log.DebugLevel, "sql statement failed", "source", gormCaller(), "error", log.SafeErr(err),
			"elapsed", elapsed, "rows", rows, "sql", cutSQL(sql))
	case elapsed > gormSlowThreshold && l.level >= logger.Warn:
		sql, rows := fc()
		log.Logw(log.WarnLevel, "slow sql statement", "source", gormCaller(), "elapsed", elapsed,
			"threshold", gormSlowThreshold, "rows", rows, "sql", cutSQL(sql))
	case l.level >= logger.Info && log.Enabled(log.DebugLevel):
		sql, rows := fc()
		log.Logw(log.DebugLevel, "sql statement", "source", gormCaller(), "elapsed", elapsed, "rows", rows,
			"sql", cutSQL(sql))
	}
}

func cutSQL(sql string) string {
	sql = strings.Join(strings.Fields(sql), " ")
	if len(sql) > gormMaxSQL {
		return sql[:gormMaxSQL] + "..."
	}
	return sql
}

// gormCaller returns file:line of the first caller outside gorm and the gateway's gorm adapters, i.e. the gateway
// code that ran the statement.
func gormCaller() string {
	pcs := make([]uintptr, 32)
	n := runtime.Callers(2, pcs)
	frames := runtime.CallersFrames(pcs[:n])
	for {
		f, more := frames.Next()
		if !strings.Contains(f.File, "gorm.io/") && !strings.HasSuffix(f.File, "/internal/gorm_logger.go") &&
			!strings.HasSuffix(f.File, "/internal/database.go") && !strings.Contains(f.File, "/runtime/") {
			return shortFile(f.File) + ":" + strconv.Itoa(f.Line)
		}
		if !more {
			return ""
		}
	}
}

// shortFile keeps the last two path elements, like the caller field of the log.
func shortFile(file string) string {
	i := strings.LastIndex(file, "/")
	if i <= 0 {
		return file
	}
	if j := strings.LastIndex(file[:i], "/"); j >= 0 {
		return file[j+1:]
	}
	return file
}
