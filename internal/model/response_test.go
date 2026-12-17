package model

import (
	"errors"
	"net/http"
	"testing"
)

type brokenWriter struct{ header http.Header }

func (w *brokenWriter) Header() http.Header { return w.header }
func (w *brokenWriter) WriteHeader(int)     {}
func (w *brokenWriter) Write([]byte) (int, error) {
	return 0, errors.New("write tcp 192.0.2.1:8088->198.51.100.2:5555: broken pipe")
}

// A failed write (the client went away) is not returned: Caddy would log it as a server error with the client's
// address in the text.
func TestWriteResponseClientGone(t *testing.T) {
	w := NewResponseWriterWrapper(&brokenWriter{header: http.Header{}})
	if err := WriteResponse(w, Response{Code: http.StatusUnauthorized, Data: "x"}); err != nil {
		t.Errorf("WriteResponse returned %v", err)
	}
	if err := WriteResponseWithStatus(w, http.StatusOK, Response{Code: 7650}); err != nil {
		t.Errorf("WriteResponseWithStatus returned %v", err)
	}
	if w.StatusCode != http.StatusOK {
		t.Errorf("status %d", w.StatusCode)
	}
}
