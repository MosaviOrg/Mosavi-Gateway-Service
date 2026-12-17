package internal

import (
	"net/http"
	"strconv"
	"time"

	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/model"
)

// IsCanonicalPubkey reports whether s is a public key in the one form the gateway accepts and forwards: 64 lower-case
// hex characters (a 32-byte x-only key). The services compare public keys as strings, so accepting other spellings of
// the same key (upper case, mixed case) would give one key several identities.
func IsCanonicalPubkey(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func CheckPubkey(param string, key string) (bool, model.Response) {
	var res model.Response

	// 1. Required value check
	if validated, res := CheckHeaderPresence(param, key); validated {
		return false, res
	}

	// 2. Format check: only the canonical form (64 lower-case hex characters) is accepted
	if !IsCanonicalPubkey(param) {
		res = model.Response{
			// To lower the chance of brute-force attacks, msg is returned in a vague form here
			Msg:  http.StatusText(http.StatusUnauthorized),
			Data: "invalid public key format",
			Code: http.StatusUnauthorized,
		}
		return false, res
	}

	return true, res
}

func CheckTimeStamp(param string, key string) (bool, model.Response) {
	var res model.Response
	// 1. Required value check
	if validated, res := CheckHeaderPresence(param, "TimeStamp"); validated {
		return false, res
	}

	// Convert the timestamp string to int64
	timestampInt, err := strconv.ParseInt(param, 10, 64)
	if err != nil {
		// If the conversion fails, return an error
		res = model.Response{
			Msg:  http.StatusText(http.StatusUnauthorized),
			Data: "invalid timestamp format",
			Code: http.StatusUnauthorized,
		}
		return false, res
	}

	// Get the current timestamp
	currentTime := time.Now().Unix()
	// 2. Check whether the timestamp difference exceeds x seconds
	if abs(currentTime-timestampInt) > EnvConfig.Basic.TimeOut {
		// If it exceeds 60 seconds, return an error
		res = model.Response{
			Msg:  http.StatusText(http.StatusRequestTimeout),
			Data: "timestamp timeout",
			Code: http.StatusRequestTimeout,
		}
		return false, res
	}
	return true, res
}

func CheckHeaderPresence(param string, key string) (bool, model.Response) {
	var res model.Response
	// Required value check
	if len(param) == 0 {
		res = model.Response{
			Msg:  http.StatusText(http.StatusUnauthorized),
			Data: key + " parameter is invalid",
			Code: http.StatusUnauthorized,
		}
		return true, res
	}
	return false, res
}

// Helper that returns the absolute value of an int64 difference
func abs(x int64) int64 {
	if x < 0 {
		return -x
	}
	return x
}
