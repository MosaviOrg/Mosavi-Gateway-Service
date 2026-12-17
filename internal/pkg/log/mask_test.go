package log

import (
	"strings"
	"testing"
)

func TestMaskPath(t *testing.T) {
	paths := map[string]string{
		"/v1/org/church/123/members?pubkey=abc&sign=zz": "/v1/org/*",
		"/v1/org":          "/v1/org/*",
		"/v1/orgx/a":       "/v1/orgx/a",
		"/getUser?sign=zz": "/getUser",
		"/health":          "/health",
		"/ws#frag":         "/ws",
	}
	for in, want := range paths {
		if got := MaskPath(in); got != want {
			t.Errorf("MaskPath(%q)=%q want %q", in, got, want)
		}
	}
}

// Download paths: the part after the prefix names the file and works as a download credential.
func TestMaskPathDownload(t *testing.T) {
	const (
		pk     = "a950f55b523fcfef805b93171459ee27664453f1719103c920cdfc8ec68495d1"
		secret = "13bb084b240049eb0bf57b6ea75533b8"
		hash   = "1e8e35b6ad2eee8863fec58b90d79a717615a0294113eff36b0af9f22c8f8481"
	)
	paths := map[string]string{
		"/api/v1/download/" + pk + "/" + secret + "/" + hash + ".jpg":     "/api/v1/download/*",
		"/api/v1/download/" + pk + "/" + secret + "/" + hash + ".jpg?x=1": "/api/v1/download/*",
		"/api/v2/download/files/" + hash + ".pdf":                         "/api/v2/download/*",
		"/API/V2/Download/files/" + hash + ".pdf":                         "/api/v2/download/*",
		"/api/v1//download/" + pk + "/" + secret + "/" + hash:             "/api/v1/download/*",
		"/api/v1/%64ownload/" + pk + "/" + secret + "/" + hash:            "/api/v1/download/*",
		"/api/v1/x/../download/" + pk + "/" + secret + "/" + hash:         "/api/v1/download/*",
		"/api/v1/download/info/../" + pk + "/" + secret + "/" + hash:      "/api/v1/download/*",
		"/api/v1/download/" + secret + "/..":                              "/api/v1/download/*",
		"/api/v1/download/info":                                           "/api/v1/download/info",
		"/api/v1/download/info?hash=" + hash:                              "/api/v1/download/info",
		"/api/v1/download":                                                "/api/v1/download",
		"/api/v1/downloads/a":                                             "/api/v1/downloads/a",
		"/api/v2/upload/init":                                             "/api/v2/upload/init",
		"/V1/ORG/church":                                                  "/v1/org/*",
		"":                                                                "",
	}
	for in, want := range paths {
		got := MaskPath(in)
		if got != want {
			t.Errorf("MaskPath(%q)=%q want %q", in, got, want)
		}
		for _, secretPart := range []string{pk, secret, hash} {
			if want != in && strings.Contains(got, secretPart) {
				t.Errorf("MaskPath(%q)=%q still contains a file identifier", in, got)
			}
		}
	}
}
