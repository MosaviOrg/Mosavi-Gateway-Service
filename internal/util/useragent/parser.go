package useragent

import (
	"strings"
)

// ParseUserAgent parses a User-Agent string into a map[string]interface{}
// Input example: "Version/1.3.1 Build/264 OS/ios OSVersion/18.4 Device/iPhone15,2"
// Output example: {"Version": "1.3.1", "Build": "264", "OS": "ios", ...}
func ParseUserAgent(ua string) map[string]interface{} {
	if ua == "" {
		return nil
	}

	result := make(map[string]interface{})

	// Split the string on spaces
	parts := strings.Fields(ua)

	for _, part := range parts {
		// Split the key/value pair on "/"
		kv := strings.SplitN(part, "/", 2)
		if len(kv) == 2 {
			key := strings.TrimSpace(kv[0])
			value := strings.TrimSpace(kv[1])

			if key != "" {
				result[key] = value
			}
		}
	}

	return result
}

// ParseUserAgentToString parses a User-Agent string and returns the value of the given key
// It returns an empty string if the key does not exist
func ParseUserAgentToString(ua, key string) string {
	parsed := ParseUserAgent(ua)
	if parsed == nil {
		return ""
	}

	if value, ok := parsed[key]; ok {
		if strValue, ok := value.(string); ok {
			return strValue
		}
	}

	return ""
}

// GetUserAgentOS returns the OS value of the User-Agent
func GetUserAgentOS(ua string) string {
	return ParseUserAgentToString(ua, "OS")
}

// GetUserAgentDevice returns the Device value of the User-Agent
func GetUserAgentDevice(ua string) string {
	return ParseUserAgentToString(ua, "Device")
}
