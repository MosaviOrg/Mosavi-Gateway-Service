package main

import (
	"reflect"
	"testing"

	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/util/useragent"
)

func TestParseUserAgent(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected map[string]interface{}
	}{
		{
			name:  "full User-Agent string",
			input: "Version/1.3.1 Build/264 OS/ios OSVersion/18.4 Device/iPhone15,2 Resolution/1179*2556 Env/98 Language/zh-Hans AppName/Mosavi BuildConfig/Release TimeZoneID/Asia/Tokyo TimeZone/UTC+09:00",
			expected: map[string]interface{}{
				"Version":     "1.3.1",
				"Build":       "264",
				"OS":          "ios",
				"OSVersion":   "18.4",
				"Device":      "iPhone15,2",
				"Resolution":  "1179*2556",
				"Env":         "98",
				"Language":    "zh-Hans",
				"AppName":     "Mosavi",
				"BuildConfig": "Release",
				"TimeZoneID":  "Asia/Tokyo",
				"TimeZone":    "UTC+09:00",
			},
		},
		{
			name:  "User-Agent with some of the fields",
			input: "Version/1.0.0 OS/android Device/Pixel5",
			expected: map[string]interface{}{
				"Version": "1.0.0",
				"OS":      "android",
				"Device":  "Pixel5",
			},
		},
		{
			name:     "empty string",
			input:    "",
			expected: nil,
		},
		{
			name:  "value containing a space",
			input: "Version/1.0.0 AppName/My App",
			expected: map[string]interface{}{
				"Version": "1.0.0",
				"AppName": "My",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := useragent.ParseUserAgent(tt.input)
			if !reflect.DeepEqual(result, tt.expected) {
				t.Errorf("ParseUserAgent() = %v, want %v", result, tt.expected)
			}
		})
	}
}

func TestParseUserAgentToString(t *testing.T) {
	ua := "Version/1.3.1 Build/264 OS/ios OSVersion/18.4 Device/iPhone15,2"

	tests := []struct {
		name     string
		key      string
		expected string
	}{
		{
			name:     "get Version",
			key:      "Version",
			expected: "1.3.1",
		},
		{
			name:     "get OS",
			key:      "OS",
			expected: "ios",
		},
		{
			name:     "get a key that does not exist",
			key:      "NotExist",
			expected: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := useragent.ParseUserAgentToString(ua, tt.key)
			if result != tt.expected {
				t.Errorf("ParseUserAgentToString() = %v, want %v", result, tt.expected)
			}
		})
	}
}

func TestGetUserAgentOS(t *testing.T) {
	ua := "Version/1.3.1 Build/264 OS/ios"
	expected := "ios"
	result := useragent.GetUserAgentOS(ua)
	if result != expected {
		t.Errorf("GetUserAgentOS() = %v, want %v", result, expected)
	}
}

func TestGetUserAgentDevice(t *testing.T) {
	ua := "Version/1.3.1 Device/iPhone15,2 OS/ios"
	expected := "iPhone15,2"
	result := useragent.GetUserAgentDevice(ua)
	if result != expected {
		t.Errorf("GetUserAgentDevice() = %v, want %v", result, expected)
	}
}

// Benchmark
func BenchmarkParseUserAgent(b *testing.B) {
	ua := "Version/1.3.1 Build/264 OS/ios OSVersion/18.4 Device/iPhone15,2 Resolution/1179*2556 Env/98 Language/zh-Hans AppName/Mosavi BuildConfig/Release TimeZoneID/Asia/Tokyo TimeZone/UTC+09:00"

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		useragent.ParseUserAgent(ua)
	}
}
