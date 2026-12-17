// Package log is the logger of the gateway plugin.
//
// Lines are written to stderr, as JSON by default (keys ts, level, logger, caller, msg, stacktrace), next to the lines
// of Caddy's own logger. Until Configure is called (right after env.toml is read) the level is INFO. Stack traces are
// attached to ERROR lines and to recovered panics only.
//
// What may be logged: see mask.go (paths), internal/pkg/logmask (public keys) and sanitize.go (errors).
package log

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

// Level is a log level.
type Level = zapcore.Level

// The levels used by the gateway.
const (
	DebugLevel = zapcore.DebugLevel
	InfoLevel  = zapcore.InfoLevel
	WarnLevel  = zapcore.WarnLevel
	ErrorLevel = zapcore.ErrorLevel
)

// The output formats accepted by Configure.
const (
	FormatJSON    = "json"
	FormatConsole = "console"
)

// loggers holds the zap loggers built for one output format. They are replaced as a whole by Configure.
type loggers struct {
	sugar  *zap.SugaredLogger // package-level functions (caller skip 1)
	ctx    *zap.Logger        // ContextLogger methods (caller skip 2)
	format string
}

var (
	level = zap.NewAtomicLevelAt(zapcore.InfoLevel)
	cur   atomic.Pointer[loggers]
	mu    sync.Mutex // serialises Configure and SetCoreForTest
)

func init() {
	cur.Store(build(FormatJSON, nil))
}

func encoderConfig(format string) zapcore.EncoderConfig {
	cfg := zapcore.EncoderConfig{
		TimeKey:        "ts",
		LevelKey:       "level",
		NameKey:        "logger",
		CallerKey:      "caller",
		MessageKey:     "msg",
		StacktraceKey:  "stacktrace",
		LineEnding:     zapcore.DefaultLineEnding,
		EncodeLevel:    zapcore.LowercaseLevelEncoder,
		EncodeTime:     zapcore.ISO8601TimeEncoder,
		EncodeDuration: zapcore.StringDurationEncoder,
		EncodeCaller:   zapcore.ShortCallerEncoder,
	}
	if format == FormatConsole {
		cfg.EncodeLevel = zapcore.CapitalLevelEncoder
	}
	return cfg
}

// build creates the loggers for format. core replaces the stderr core (tests only).
func build(format string, core zapcore.Core) *loggers {
	if core == nil {
		var enc zapcore.Encoder
		if format == FormatConsole {
			enc = zapcore.NewConsoleEncoder(encoderConfig(format))
		} else {
			enc = zapcore.NewJSONEncoder(encoderConfig(format))
		}
		core = zapcore.NewCore(enc, zapcore.Lock(os.Stderr), level)
	}
	base := zap.New(core, zap.AddCaller(), zap.AddStacktrace(zapcore.ErrorLevel),
		zap.ErrorOutput(zapcore.Lock(os.Stderr))).Named("gateway")
	return &loggers{
		sugar:  base.WithOptions(zap.AddCallerSkip(1)).Sugar(),
		ctx:    base.WithOptions(zap.AddCallerSkip(2)),
		format: format,
	}
}

// ParseLevel parses debug, info, warn (warning) or error, in any letter case. "" gives the default (info).
func ParseLevel(s string) (Level, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "":
		return InfoLevel, nil
	case "debug":
		return DebugLevel, nil
	case "info":
		return InfoLevel, nil
	case "warn", "warning":
		return WarnLevel, nil
	case "error":
		return ErrorLevel, nil
	}
	return InfoLevel, fmt.Errorf("unknown log level %q (use debug, info, warn or error)", s)
}

func parseFormat(s string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", FormatJSON:
		return FormatJSON, nil
	case FormatConsole:
		return FormatConsole, nil
	}
	return FormatJSON, fmt.Errorf("unknown log format %q (use json or console)", s)
}

// Configure sets the level and the output format; it is called after the configuration is read. An empty value
// selects the default (level info, format json); an unknown value also selects the default and is reported in the
// returned error, the other setting is applied anyway. changed reports whether the level or the format differs from
// before.
func Configure(levelName, format string) (changed bool, err error) {
	lvl, errLevel := ParseLevel(levelName)
	f, errFormat := parseFormat(format)

	mu.Lock()
	defer mu.Unlock()
	if level.Level() != lvl {
		level.SetLevel(lvl)
		changed = true
	}
	if cur.Load().format != f {
		cur.Store(build(f, nil))
		changed = true
	}
	if errLevel != nil {
		return changed, errLevel
	}
	return changed, errFormat
}

// Settings returns the level and the output format in effect.
func Settings() (levelName, format string) {
	return level.Level().String(), cur.Load().format
}

// Enabled reports whether lines of level lvl are written.
func Enabled(lvl Level) bool {
	return level.Enabled(lvl)
}

// SetCoreForTest sends every line to core instead of stderr and sets the level to lvl, until the returned function
// is called. For tests.
func SetCoreForTest(core zapcore.Core, lvl Level) (restore func()) {
	mu.Lock()
	prev, prevLevel := cur.Load(), level.Level()
	level.SetLevel(lvl)
	cur.Store(build(prev.format, core))
	mu.Unlock()
	return func() {
		mu.Lock()
		cur.Store(prev)
		level.SetLevel(prevLevel)
		mu.Unlock()
	}
}

// ContextLogger adds the trace ids of a request (fields trace_id and root_trace_id) to every line.
type ContextLogger struct {
	traceId     string
	rootTraceId string
}

// WithTraceId returns a logger that adds the TraceId to every line.
func WithTraceId(traceId string) *ContextLogger {
	return &ContextLogger{traceId: traceId}
}

// WithTraceIds returns a logger that adds the TraceId and the RootTraceId to every line.
func WithTraceIds(traceId, rootTraceId string) *ContextLogger {
	return &ContextLogger{
		traceId:     traceId,
		rootTraceId: rootTraceId,
	}
}

func (cl *ContextLogger) fields(extra int) []zap.Field {
	f := make([]zap.Field, 0, 2+extra)
	if cl.rootTraceId != "" {
		f = append(f, zap.String("root_trace_id", cl.rootTraceId))
	}
	if cl.traceId != "" {
		f = append(f, zap.String("trace_id", cl.traceId))
	}
	return f
}

// write is called directly by every exported ContextLogger method (the caller skip relies on that depth). msg is
// only evaluated when the level is enabled.
func (cl *ContextLogger) write(lvl Level, msg func() string, kv []any) {
	l := cur.Load().ctx
	if !l.Core().Enabled(lvl) {
		return
	}
	ce := l.Check(lvl, msg())
	if ce == nil {
		return
	}
	fields := cl.fields(len(kv)/2 + 1)
	for i := 0; i < len(kv); i += 2 {
		key, ok := kv[i].(string)
		if !ok {
			key = fmt.Sprint(kv[i])
		}
		if i+1 < len(kv) {
			fields = append(fields, zap.Any(key, kv[i+1]))
		} else {
			fields = append(fields, zap.String(key, "<missing>"))
		}
	}
	ce.Write(fields...)
}

func sprintf(template string, args []any) func() string {
	return func() string {
		if len(args) == 0 {
			return template
		}
		return fmt.Sprintf(template, args...)
	}
}

func sprint(args []any) func() string {
	return func() string { return fmt.Sprint(args...) }
}

// Recovered logs v, a value returned by recover(), at ERROR with the stack of the panic and the trace ids. It must
// be called from the deferred function that recovered v. what names the handler or job.
func (cl *ContextLogger) Recovered(what string, v any) {
	cl.write(ErrorLevel, func() string { return "panic recovered" }, []any{"in", what, "panic", Scrub(fmt.Sprint(v))})
}

// Logw writes msg at level lvl with the key / value pairs kv as fields.
func (cl *ContextLogger) Logw(lvl Level, msg string, kv ...any) {
	cl.write(lvl, func() string { return msg }, kv)
}

// Logf writes a formatted message at level lvl.
func (cl *ContextLogger) Logf(lvl Level, template string, args ...any) {
	cl.write(lvl, sprintf(template, args), nil)
}

func (cl *ContextLogger) Debugf(template string, args ...any) {
	cl.write(DebugLevel, sprintf(template, args), nil)
}

func (cl *ContextLogger) Debug(args ...any) { cl.write(DebugLevel, sprint(args), nil) }

func (cl *ContextLogger) Infof(template string, args ...any) {
	cl.write(InfoLevel, sprintf(template, args), nil)
}

func (cl *ContextLogger) Info(args ...any) { cl.write(InfoLevel, sprint(args), nil) }

func (cl *ContextLogger) Warnf(template string, args ...any) {
	cl.write(WarnLevel, sprintf(template, args), nil)
}

func (cl *ContextLogger) Warn(args ...any) { cl.write(WarnLevel, sprint(args), nil) }

func (cl *ContextLogger) Errorf(template string, args ...any) {
	cl.write(ErrorLevel, sprintf(template, args), nil)
}

func (cl *ContextLogger) Error(args ...any) { cl.write(ErrorLevel, sprint(args), nil) }

func (cl *ContextLogger) Fatalf(template string, args ...any) {
	cl.write(zapcore.FatalLevel, sprintf(template, args), nil)
}

func (cl *ContextLogger) Fatal(args ...any) { cl.write(zapcore.FatalLevel, sprint(args), nil) }

// Package-level functions.

// Logw writes msg at level lvl with the key / value pairs kv as fields.
func Logw(lvl Level, msg string, kv ...any) { cur.Load().sugar.Logw(lvl, msg, kv...) }

func Fatalf(template string, args ...any) { cur.Load().sugar.Fatalf(template, args...) }

func Fatal(args ...any) { cur.Load().sugar.Fatal(args...) }

func Error(args ...any) { cur.Load().sugar.Error(args...) }

func Errorf(template string, args ...any) { cur.Load().sugar.Errorf(template, args...) }

func Warnf(template string, args ...any) { cur.Load().sugar.Warnf(template, args...) }

func Warn(args ...any) { cur.Load().sugar.Warn(args...) }

func Debugf(template string, args ...any) { cur.Load().sugar.Debugf(template, args...) }

func Debug(args ...any) { cur.Load().sugar.Debug(args...) }

func Infof(template string, args ...any) { cur.Load().sugar.Infof(template, args...) }

func Info(args ...any) { cur.Load().sugar.Info(args...) }
