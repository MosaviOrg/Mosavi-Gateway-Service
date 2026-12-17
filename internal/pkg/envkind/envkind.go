// Package envkind normalizes an environment code (e.g. acme-prod / other-prod) to an environment kind.
//
// The gateway serves several brands at the same time; environment codes look like "<brand code>-<kind>".
// Comparing strings directly (env == "acme-prod") would leave a new brand without the matching log level, DB logging policy, etc.,
// so the kind is parsed here in one place.
//
// It lives in a dependency-free leaf package because internal/pkg/log is imported by internal;
// putting these functions in internal would create a log -> internal -> log import cycle.
package envkind

import "strings"

// Kind is the environment kind, independent of the brand code.
type Kind string

const (
	KindDev   Kind = "dev"
	KindStage Kind = "stage"
	KindPre   Kind = "pre"
	KindProd  Kind = "prod"
)

// Parse returns the kind of an environment code.
//
// By convention the code looks like "<brand code>-<kind>" (acme-prod / other-prod) or a bare "<kind>" (prod).
// The segment after the last '-' is matched exactly; strings.Contains is not used,
// so that codes such as "xx-preview-old" are not misjudged.
//
// KindDev is returned for an unrecognized code, which is the most conservative result: the most detailed logs and no production-side output suppression.
//
// Note that "release" is deliberately not mapped to KindProd: before this change it was only recognized separately by Basic.IsRelease()
// and did not get the production-side log suppression. Mapping it to KindProd would change the existing behaviour of that value.
func Parse(env string) Kind {
	s := strings.ToLower(strings.TrimSpace(env))
	if i := strings.LastIndex(s, "-"); i >= 0 {
		s = s[i+1:]
	}

	switch s {
	case "prod", "production":
		return KindProd
	case "pre", "preview":
		return KindPre
	case "stage", "staging":
		return KindStage
	default:
		return KindDev
	}
}

// IsProd reports whether this is a production environment (acme-prod / other-prod, etc.). "release" is not included; see Parse for the reason.
func IsProd(env string) bool { return Parse(env) == KindProd }

// IsPre reports whether this is a pre-release environment (acme-pre / other-pre ...).
func IsPre(env string) bool { return Parse(env) == KindPre }

// IsStage reports whether this is a staging environment (acme-stage / other-stage ...).
func IsStage(env string) bool { return Parse(env) == KindStage }
