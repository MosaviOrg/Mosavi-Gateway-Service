package envkind

import "testing"

func TestParse(t *testing.T) {
	cases := []struct {
		env  string
		want Kind
	}{
		// Existing mosavi brand: must give the same result as the string comparison before the change
		{"acme-prod", KindProd},
		{"acme-pre", KindPre},
		{"acme-stage", KindStage},
		// release is recognized separately by Basic.IsRelease() and did not get the production-side log suppression before the change,
		// so it is deliberately mapped to KindDev to keep the existing behaviour
		{"release", KindDev},

		// Another brand
		{"other-prod", KindProd},
		{"other-pre", KindPre},
		{"other-stage", KindStage},

		// Synonymous spellings
		{"production", KindProd},
		{"preview", KindPre},
		{"staging", KindStage},
		{"acme-preview", KindPre},

		// Case and whitespace
		{"ACME-PROD", KindProd},
		{"  other-Prod  ", KindProd},

		// Anything unrecognized falls back to dev (the most conservative)
		{"", KindDev},
		{"dev", KindDev},
		{"other", KindDev},
		{"acme-prd", KindDev},
		{"prod-acme", KindDev},
	}

	for _, c := range cases {
		if got := Parse(c.env); got != c.want {
			t.Errorf("Parse(%q) = %q, want %q", c.env, got, c.want)
		}
	}
}

func TestHelpers(t *testing.T) {
	cases := []struct {
		env                   string
		prod, pre, stageState bool
	}{
		{"acme-prod", true, false, false},
		{"other-prod", true, false, false},
		{"acme-pre", false, true, false},
		{"other-pre", false, true, false},
		{"acme-stage", false, false, true},
		{"other-stage", false, false, true},
		{"", false, false, false},
	}

	for _, c := range cases {
		if got := IsProd(c.env); got != c.prod {
			t.Errorf("IsProd(%q) = %v, want %v", c.env, got, c.prod)
		}
		if got := IsPre(c.env); got != c.pre {
			t.Errorf("IsPre(%q) = %v, want %v", c.env, got, c.pre)
		}
		if got := IsStage(c.env); got != c.stageState {
			t.Errorf("IsStage(%q) = %v, want %v", c.env, got, c.stageState)
		}
	}
}
