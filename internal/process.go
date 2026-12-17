package internal

import (
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"

	apicontext "github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/context"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/log"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/logmask"
	requtil "github.com/MosaviOrg/Mosavi-Gateway-Service/internal/util/request"
	"github.com/btcsuite/btcd/btcec/v2/schnorr" // import the schnorr signature package
)

// VerifyRequest verifies the signature with the shared fixed key Basic.Token as the last element of the signing string
// (used when there is no JWT: [auth] disabled, the login request, and APIs exempt from the JWT).
func VerifyRequest(apiCtx *apicontext.ApiContext, request *http.Request) (bool, error) {
	return VerifyRequestWithToken(apiCtx, request, "")
}

// VerifyRequestWithToken verifies the signature with token as the last element of the signing string; Basic.Token is used when token is empty (with a JWT, the raw JWT is passed).
//
// It does not log: a malformed or wrong signature is a client error that the handler logs once with RejectReason.
func VerifyRequestWithToken(apiCtx *apicontext.ApiContext, request *http.Request, token string) (bool, error) {
	jwtToken := token != ""
	if !jwtToken {
		token = EnvConfig.Basic.Token
	}

	var bodyBytes = []byte("{}")
	var textPlain = ""
	var err error
	limit := EnvConfig.Basic.BodyLimit()

	if request.Method == http.MethodConnect {
		// HTTP/2 / HTTP/3 WebSocket (extended CONNECT): the body is the tunnel stream that follows the handshake,
		// not a request body, so it is not read. Same as an HTTP/1.1 WebSocket upgrade, whose frames are not signed.
	} else if strings.Contains(request.Header.Get("Content-Type"), "application/json") {

		// Read the request body (at most limit bytes)
		bodyBytes, err = readBodyLimited(request, limit)
		if err != nil {
			return false, err
		}

		if len(bodyBytes) == 0 {
			bodyBytes = []byte("{}")
		}

		// Sort the JSON object
		sortedBytes, err := sortJSON(apiCtx, bodyBytes)
		if err != nil {
			return false, err
		}
		bodyBytes = sortedBytes

		// Write the data that was read back into request.Body so that later handlers can read it again
		request.Body = io.NopCloser(bytes.NewBuffer(bodyBytes))
	} else if strings.Contains(request.Header.Get("Content-Type"), "text/plain") {
		// Read the request body (at most limit bytes)
		bodyBytes, err = readBodyLimited(request, limit)
		if err != nil {
			return false, err
		}

		if len(bodyBytes) == 0 {
			bodyBytes = []byte("{}")
		}

		textPlain = string(bodyBytes)
		request.Body = io.NopCloser(bytes.NewBuffer(bodyBytes))
	} else if request.Body != nil && request.Body != http.NoBody {
		// Any other or no Content-Type: the raw body is signed as Data, exactly as it is forwarded, so a request
		// cannot carry a body that its signature does not cover. An empty body is signed as {} (a request without a body).
		raw, err := readBodyLimited(request, limit)
		if err != nil {
			return false, err
		}
		request.Body = io.NopCloser(bytes.NewReader(raw))
		if len(raw) > 0 {
			bodyBytes = raw
		}
	}

	// Remove the auth parameters from the query before building the path used for the signature (same input as when the client generates the signature).
	// Note: this only affects the local path variable; pubkey/timestamp/sign stay on r.URL and are forwarded with the request,
	// because some clients (WebSocket in particular) rely on the downstream reading these fields from the query.
	// The original order and encoding of the other parameters are kept to avoid a signature mismatch.
	path := request.URL.Path
	if cleaned := requtil.StripAuthQueryParams(request.URL.RawQuery); cleaned != "" {
		path += "?" + cleaned
	}

	// Extract the key information from the request headers, used to generate the signature.
	// The signing string is built the same way for every client: the User-Agent (client OS, app version) is not read here.
	strBody := string(bodyBytes)
	if textPlain != "" {
		strBody = textPlain
	}

	pubkey := request.Header.Get("Pubkey")
	sign := request.Header.Get("Sign")
	signParams := map[string]string{
		"Pubkey":    pubkey,
		"Method":    strings.ToUpper(request.Method),
		"Path":      path,
		"Data":      strBody,
		"Timestamp": request.Header.Get("Timestamp"),
	}

	// Verify the signature
	return verify(apiCtx, signParams, signParams["Pubkey"], sign, token)
}

// signatureInputError is returned for a malformed public key or signature header (a client error). Its fields are
// unexported, so it encodes as {} in JSON exactly like the fmt errors it replaced (the handler puts the error into
// the 401 response); its text is unchanged.
type signatureInputError struct {
	reason string // fixed text for the log
	msg    string
	err    error
}

func (e *signatureInputError) Error() string { return e.msg }

func (e *signatureInputError) Unwrap() error { return e.err }

// unsupportedBodyError is returned when a JSON body is neither an object nor an array (a client error). It encodes
// as {} like the error it replaced.
type unsupportedBodyError struct{ msg string }

func (e *unsupportedBodyError) Error() string { return e.msg }

// RejectReason returns a fixed, loggable description of an error returned by VerifyRequestWithToken (the error
// texts can quote parts of the request) and whether it is a server-side fault rather than a client error.
func RejectReason(err error) (reason string, serverFault bool) {
	var sigErr *signatureInputError
	var syntaxErr *json.SyntaxError
	var bodyErr *unsupportedBodyError
	var unsupportedValue *json.UnsupportedValueError
	var unsupportedType *json.UnsupportedTypeError
	var marshalerErr *json.MarshalerError
	switch {
	case err == nil:
		return "signature mismatch", false
	case errors.Is(err, ErrBodyTooLarge):
		return "request body too large", false
	case errors.As(err, &sigErr):
		return sigErr.reason, false
	case errors.As(err, &syntaxErr), errors.Is(err, io.ErrUnexpectedEOF):
		return "invalid JSON body", false
	case errors.As(err, &bodyErr):
		return "JSON body is neither an object nor an array", false
	case errors.As(err, &unsupportedValue), errors.As(err, &unsupportedType), errors.As(err, &marshalerErr):
		// sortJSON could not encode a decoded body again (it logs the ERROR itself)
		return "cannot re-encode the JSON body", true
	default:
		// reading the body failed: the client went away or was too slow
		return "request body could not be read", false
	}
}

// ErrBodyTooLarge is returned by VerifyRequestWithToken when the request body is longer than [basic] MaxBodyBytes.
var ErrBodyTooLarge = errors.New("request body too large")

// readBodyLimited reads the request body, at most limit bytes. A longer body (by Content-Length or by what is read)
// gives ErrBodyTooLarge without reading the rest; so does Caddy's request_body limit when it is hit first.
// A nil or empty body gives nil.
func readBodyLimited(r *http.Request, limit int64) ([]byte, error) {
	if r.Body == nil || r.Body == http.NoBody {
		return nil, nil
	}
	if r.ContentLength > limit {
		return nil, ErrBodyTooLarge
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return nil, ErrBodyTooLarge
		}
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, ErrBodyTooLarge
	}
	return b, nil
}

// verify checks the signature of the request.
func verify(apiCtx *apicontext.ApiContext, signParams map[string]string, pubkey string, sign string, token string) (bool, error) {
	messageHex := genSignParamsMD5(apiCtx, signParams, token)
	return verifySignature(apiCtx, pubkey, sign, messageHex)
}

// Function that generates the signature from the request header information and the API key
func genSignParamsMD5(apiCtx *apicontext.ApiContext, params map[string]string, token string) string {
	keys := make([]string, 0, len(params))
	for key := range params {
		keys = append(keys, key)
	}
	sort.Strings(keys) // sort the keys

	paramsList := make([]string, 0, len(keys))
	for _, key := range keys {
		paramsList = append(paramsList, fmt.Sprintf("%s=%s", key, params[key]))
	}
	paramsStr := strings.Join(paramsList, "&")

	signStr := paramsStr + "&Token=" + token

	hash := md5.Sum([]byte(signStr))
	result := hex.EncodeToString(hash[:])
	return result
}

// Function that verifies the message signature
func verifySignature(apiCtx *apicontext.ApiContext, pubKey string, sign string, messageHex string) (bool, error) {
	return verifyMessageSignature(apiCtx, pubKey, messageHex, sign)
}

// Verify the signature using the public key, the signature and the extra information
func verifyMessageSignature(apiCtx *apicontext.ApiContext, pubkeyHex string, message string, headerSign string) (bool, error) {
	// Decode the public key
	pk, err := hex.DecodeString(pubkeyHex)
	if err != nil {
		return false, &signatureInputError{reason: "public key is not hex", err: err,
			msg: fmt.Sprintf("event pubkey '%s' is invalid hex: %v", logmask.Pubkey(pubkeyHex), err)}
	}

	// Parse the public key
	pubkey, err := schnorr.ParsePubKey(pk)
	if err != nil {
		return false, &signatureInputError{reason: "public key is not a valid curve point", err: err,
			msg: fmt.Sprintf("event has invalid pubkey '%s': %v", logmask.Pubkey(pubkeyHex), err)}
	}

	// Decode the signature
	decodeSign, err := hex.DecodeString(headerSign)
	if err != nil {
		return false, &signatureInputError{reason: "signature is not hex", err: err,
			msg: fmt.Sprintf("decodeSign is invalid hex: %v", err)}
	}
	signature, err := schnorr.ParseSignature(decodeSign)
	if err != nil {
		return false, &signatureInputError{reason: "signature cannot be parsed", err: err,
			msg: fmt.Sprintf("failed to parse signature: %v", err)}
	}

	// Verify the signature
	messageHash := sha256.Sum256([]byte(message))
	return signature.Verify(messageHash[:], pubkey), nil
}

// Verify the signature using the public key, the signature and the extra information
func sortJSON(apiCtx *apicontext.ApiContext, bodyBytes []byte) ([]byte, error) {
	// Sort the key-value pairs lexicographically
	// Decode the JSON data into a map
	var jsonData interface{}
	if err := json.Unmarshal(bodyBytes, &jsonData); err != nil {
		return nil, err // client error: the handler logs it
	}

	switch data := jsonData.(type) {
	case map[string]interface{}:
		// Handle a JSON object
		// Sort the keys of the map
		var keys []string
		for k := range data {
			keys = append(keys, k)
		}
		sort.Strings(keys)

		// Create an ordered map
		sortedMap := make(map[string]interface{})
		for _, k := range keys {
			sortedMap[k] = data[k]
		}

		// Encode sortedMap back to JSON
		// HTML escaping must be turned off: by default json.Marshal rewrites & < > as
		// & < >, while the client signs the unescaped raw body,
		// and a different signing string on the two sides makes verification fail with 401.
		// users whose friend nickname contains & always got 401 when calling the API.
		//
		// Note: U+2028 / U+2029 are escaped by Go unconditionally (not controlled by SetEscapeHTML),
		// so verification still fails when a nickname contains these two characters; this is a known remaining issue.
		var buf bytes.Buffer
		encoder := json.NewEncoder(&buf)
		encoder.SetEscapeHTML(false)
		if err := encoder.Encode(sortedMap); err != nil {
			// A server-side fault (a decoded body always encodes again); the handler logs the refusal at DEBUG.
			log.WithTraceIds(apiCtx.GetTraceId(), apiCtx.GetRootTraceId()).Errorf("cannot re-encode a decoded JSON body: %v", err)
			return nil, err
		}
		// Encode appends a newline at the end; it must be removed, otherwise the extra newline in the signing string also causes a mismatch
		sortedBytes := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
		return sortedBytes, nil
	case []interface{}:
		// Handle a JSON array
		return bodyBytes, nil
	default:
		// client error (a JSON string, number, boolean or null): the handler logs it
		return nil, &unsupportedBodyError{msg: fmt.Sprintf("unexpected data type: %T", jsonData)}
	}

}
