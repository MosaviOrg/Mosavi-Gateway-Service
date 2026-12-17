package useragent

import (
	"reflect"
	"testing"
)

func TestStatsUserAgent(t *testing.T) {
	tests := []struct {
		name string
		ua   string
		want map[string]interface{}
	}{
		{
			name: "full iOS UA: only allowed keys, major OSVersion",
			ua:   "Version/1.3.1 Build/264 OS/ios OSVersion/18.4 Device/iPhone15,2 Resolution/1179*2556 Env/98 Language/zh-Hans AppName/Mosavi BuildConfig/Release TimeZoneID/Asia/Tokyo TimeZone/UTC+09:00 Platform/mobile Environment/prod isForeground/1",
			want: map[string]interface{}{
				"Version":    "1.3.1",
				"Build":      "264",
				"OS":         "ios",
				"OSVersion":  "18",
				"AppName":    "Mosavi",
				"TimeZoneID": "Asia/Tokyo",
			},
		},
		{
			name: "Android UA: SDK level without a dot is kept as is",
			ua:   "Version/1.9.2 Build/190 OS/android OSVersion/34 Device/Pixel_8 Resolution/1080*2400 Env/12 Language/ja AppName/Mosavi BuildConfig/Release TimeZoneID/Asia/Shanghai TimeZone/UTC+08:00",
			want: map[string]interface{}{
				"Version":    "1.9.2",
				"Build":      "190",
				"OS":         "android",
				"OSVersion":  "34",
				"AppName":    "Mosavi",
				"TimeZoneID": "Asia/Shanghai",
			},
		},
		{
			name: "missing keys are not filled with empty values",
			ua:   "Version/1.0.0 OS/ios Device/iPhone15,2",
			want: map[string]interface{}{
				"Version": "1.0.0",
				"OS":      "ios",
			},
		},
		{
			name: "no parsable key gives an empty map",
			ua:   "Unknown-Client",
			want: map[string]interface{}{},
		},
		{
			name: "empty string gives nil",
			ua:   "",
			want: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := StatsUserAgent(tt.ua)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("StatsUserAgent() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestStatsUserAgentDropsDeviceKeys(t *testing.T) {
	got := StatsUserAgent("Version/1.3.1 Device/iPhone15,2 Resolution/1179*2556 Language/zh-Hans Env/98 BuildConfig/Release TimeZone/UTC+09:00 Environment/prod isForeground/1 Platform/mobile")
	for _, k := range []string{"Device", "Resolution", "Language", "Env", "BuildConfig", "TimeZone", "Environment", "isForeground", "Platform"} {
		if _, ok := got[k]; ok {
			t.Errorf("key %q must not be stored", k)
		}
	}
}
