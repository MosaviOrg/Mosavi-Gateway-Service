package constant

const (
	HeaderKeyUserAgent      string = "User-Agent"
	HeaderKeyXForwardedHost string = "X-Forwarded-Host"
)

const (
	AppName      string = "Mosavi"
	UAKeyAppName string = "AppName"
)

// AllowedHostnames is the legacy fallback allow-list, used only when a handler has no allowed_hosts configured.
// Replace the placeholder with your own hostnames, or set allowed_hosts in the handler config instead.
var AllowedHostnames = []string{
	"example.net",
	"localhost",
}

const (
	ThresholdBytes int64 = 1024 * 1024 * 1024
)

var ExcludedPaths = map[string]bool{
	"/health":           true,
	"/v1/timestamp/":    true,
	"/testVerify":       true,
	"/api/v1/health":    true,
	"/chat-call/health": true,
	// Health check of the call service, listed so that probes sent through the gateway do not fill req_log.
	"/chat-callsvc-stream/health": true,
}

const (
	PathRegisterUser string = "/register_user"
)

const (
	StatsTypeRegister string = "register"
	StatsTypeLaunch   string = "launch"
	StatsTypeLogin    string = "login"
)
