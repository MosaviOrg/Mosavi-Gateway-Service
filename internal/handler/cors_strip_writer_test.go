package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCorsStripWriter_OverridesUpstreamCORS(t *testing.T) {
	rec := httptest.NewRecorder()
	corsW := &corsStripWriter{ResponseWriter: rec}

	// Simulate CORS headers set by the upstream service
	corsW.Header().Set("Access-Control-Allow-Origin", "https://evil.com")
	corsW.Header().Set("Access-Control-Allow-Headers", "X-Custom-Header")

	corsW.WriteHeader(http.StatusOK)

	got := rec.Header().Get("Access-Control-Allow-Origin")
	if got != corsAllowOrigin {
		t.Errorf("Access-Control-Allow-Origin = %q, want %q", got, corsAllowOrigin)
	}
	gotHeaders := rec.Header().Get("Access-Control-Allow-Headers")
	if gotHeaders != corsAllowHeaders {
		t.Errorf("Access-Control-Allow-Headers = %q, want %q", gotHeaders, corsAllowHeaders)
	}
	gotMethods := rec.Header().Get("Access-Control-Allow-Methods")
	if gotMethods != corsAllowMethods {
		t.Errorf("Access-Control-Allow-Methods = %q, want %q", gotMethods, corsAllowMethods)
	}
}

func TestCorsStripWriter_NoCORSFromUpstream(t *testing.T) {
	rec := httptest.NewRecorder()
	corsW := &corsStripWriter{ResponseWriter: rec}

	// The upstream sets no CORS header at all
	corsW.WriteHeader(http.StatusOK)

	got := rec.Header().Get("Access-Control-Allow-Origin")
	if got != corsAllowOrigin {
		t.Errorf("Access-Control-Allow-Origin = %q, want %q", got, corsAllowOrigin)
	}
}

func TestCorsStripWriter_MultipleValuesOverridden(t *testing.T) {
	rec := httptest.NewRecorder()
	corsW := &corsStripWriter{ResponseWriter: rec}

	// Simulate the upstream returning multiple values (the case that causes the "*, *" problem)
	corsW.Header().Add("Access-Control-Allow-Origin", "*")
	corsW.Header().Add("Access-Control-Allow-Origin", "*")

	corsW.WriteHeader(http.StatusOK)

	values := rec.Header().Values("Access-Control-Allow-Origin")
	if len(values) != 1 || values[0] != corsAllowOrigin {
		t.Errorf("Access-Control-Allow-Origin values = %v, want single [%q]", values, corsAllowOrigin)
	}
}

func TestCorsStripWriter_WriteWithoutExplicitWriteHeader(t *testing.T) {
	rec := httptest.NewRecorder()
	corsW := &corsStripWriter{ResponseWriter: rec}

	// Simulate the upstream calling Write directly without WriteHeader (POST responses, etc.)
	corsW.Header().Set("Access-Control-Allow-Origin", "https://upstream.example.com")
	corsW.Write([]byte(`{"status":"ok"}`))

	got := rec.Header().Get("Access-Control-Allow-Origin")
	if got != corsAllowOrigin {
		t.Errorf("Access-Control-Allow-Origin = %q, want %q (Write should trigger implicit WriteHeader)", got, corsAllowOrigin)
	}
	if rec.Code != http.StatusOK {
		t.Errorf("status code = %d, want %d", rec.Code, http.StatusOK)
	}
}

func TestCorsStripWriter_Unwrap(t *testing.T) {
	rec := httptest.NewRecorder()
	corsW := &corsStripWriter{ResponseWriter: rec}

	unwrapped := corsW.Unwrap()
	if unwrapped != rec {
		t.Error("Unwrap() should return the underlying ResponseWriter")
	}
}
