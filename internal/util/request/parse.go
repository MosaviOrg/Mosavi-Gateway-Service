package request

import "strings"

func ParseCustomUA(ua string) map[string]string {
	result := make(map[string]string)

	// Split each key/value pair on spaces
	parts := strings.Split(ua, " ")
	for _, part := range parts {
		if kv := strings.SplitN(part, "/", 2); len(kv) == 2 {
			key := strings.TrimSpace(kv[0])
			value := strings.TrimSpace(kv[1])
			result[key] = value
		}
	}

	return result
}
