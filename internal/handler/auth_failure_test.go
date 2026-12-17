package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/auth"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/model"
)

// Business codes such as 7650 cannot be written as the HTTP status (Go panics on status codes > 999): the HTTP status and the body code are written separately.
func TestWriteAuthFailure(t *testing.T) {
	cases := []struct {
		f          *auth.Failure
		wantStatus int
	}{
		{&auth.Failure{HTTPStatus: http.StatusUnauthorized, Code: 7407, Msg: "invalid signature"}, http.StatusUnauthorized},
		{&auth.Failure{HTTPStatus: http.StatusOK, Code: 7651, Msg: "login invalid: evicted",
			Data: &auth.LoginInvalidData{Reason: "evicted", TerminatedAt: 1759629000000}}, http.StatusOK},
	}
	for _, c := range cases {
		rec := httptest.NewRecorder()
		if err := writeAuthFailure(model.NewResponseWriterWrapper(rec), c.f); err != nil {
			t.Fatal(err)
		}
		if rec.Code != c.wantStatus {
			t.Fatalf("HTTP %d, want %d", rec.Code, c.wantStatus)
		}
		var body struct {
			Code int             `json:"code"`
			Msg  string          `json:"msg"`
			Data json.RawMessage `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if body.Code != c.f.Code || body.Msg != c.f.Msg {
			t.Fatalf("body = %s", rec.Body.String())
		}
		if c.f.Data == nil && string(body.Data) != "{}" {
			t.Fatalf("data should be {} when there is no extra data, got %s", body.Data)
		}
	}
}

func TestLoginAndRefreshRequest(t *testing.T) {
	req := func(method, path string) *http.Request { return httptest.NewRequest(method, path, nil) }
	if !isLoginRequest(req(http.MethodPost, auth.PathLogin)) || isLoginRequest(req(http.MethodGet, auth.PathLogin)) {
		t.Fatal("the login API is only POST /api/v1/auth/login")
	}
	if !isRefreshRequest(req(http.MethodPost, auth.PathRefresh)) || isRefreshRequest(req(http.MethodPost, auth.PathRefresh+"/x")) {
		t.Fatal("the token refresh API is only POST /api/v1/auth/token/refresh")
	}
}
