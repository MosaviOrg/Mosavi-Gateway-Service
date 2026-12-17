package common

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/model"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/model/schema/gateway"
	apicontext "github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/context"
)

// The identity statistics and the Redis activity record are written only for the verified public key passed
// by the handler, never for the client's Pubkey header, and the request body is not read.
func TestToSaveRequestData_StatsOnlyForVerifiedPubkey(t *testing.T) {
	orig := internal.EnvConfig
	internal.EnvConfig.Basic.SkipIdentityStats = false
	t.Cleanup(func() { internal.EnvConfig = orig })

	var activity, stats []string
	origActivity, origStats := recordActivity, saveFirstStats
	recordActivity = func(pubkey, _, _ string, _ int) { activity = append(activity, pubkey) }
	saveFirstStats = func(_ *apicontext.ApiContext, s gateway.UserDailyIdentityFirstStats) { stats = append(stats, s.Pubkey) }
	t.Cleanup(func() { recordActivity, saveFirstStats = origActivity, origStats })

	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	verified := hex.EncodeToString(b)
	headerKey := strings.Repeat("ab", 32)

	for _, c := range []struct {
		name, verified, want string
	}{
		{"not verified", "", ""},
		{"not a canonical key", strings.ToUpper(verified), ""},
		{"verified", verified, verified},
	} {
		t.Run(c.name, func(t *testing.T) {
			activity, stats = nil, nil
			r := httptest.NewRequest(http.MethodPost, "/api/v1/profile", failingBody{t})
			r.Header.Set("Pubkey", headerKey)
			ToSaveRequestData(r, model.NewResponseWriterWrapper(httptest.NewRecorder()), apicontext.NewApiContext(r), c.verified)
			if c.want == "" {
				if len(activity) != 0 || len(stats) != 0 {
					t.Fatalf("activity %q, stats %q, want none", activity, stats)
				}
				return
			}
			if len(activity) != 1 || activity[0] != c.want || len(stats) != 1 || stats[0] != c.want {
				t.Fatalf("activity %q, stats %q, want one record each for the verified key", activity, stats)
			}
		})
	}
}

// failingBody fails the test when the body is read.
type failingBody struct{ t *testing.T }

func (f failingBody) Read([]byte) (int, error) {
	f.t.Error("the request body was read")
	return 0, http.ErrBodyReadAfterClose
}
