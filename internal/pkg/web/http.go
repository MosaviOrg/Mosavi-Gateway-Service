package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"time"

	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/log"
)

var httpClient = &http.Client{Timeout: time.Second * 30}

// httpRequest sends an HTTP request and returns the generic response body.
//
// Errors are returned, not logged: the caller logs a failure once (through log.SafeErr). The request URL is removed
// from transport errors, since it may carry a query string or a webhook secret.
func httpRequest[R any, T any](method, url string, headers map[string]string, data T) (res R, err error) {
	var body io.Reader
	// Check whether data is the zero value of its type
	if !reflect.ValueOf(data).IsZero() {
		jsonData, err := json.Marshal(data)
		if err != nil {
			return res, err
		}
		body = bytes.NewBuffer(jsonData)
	}

	req, err := http.NewRequest(method, url, body)
	if err != nil {
		return res, withoutURL(err)
	}

	// Set the custom HTTP headers
	for key, value := range headers {
		req.Header.Set(key, value)
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		// The URL (which may carry a query string or a webhook secret) is removed from the error text
		return res, withoutURL(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		// Drain the body so that the connection can be reused; its content is not used, a read error does not matter
		_, _ = io.Copy(io.Discard, resp.Body)
		return res, fmt.Errorf("server returned non-OK status: %v", resp.Status)
	}

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return res, err
	}

	if len(respBody) != 0 {
		// Check whether the response content is valid JSON
		if json.Valid(respBody) {
			err = json.Unmarshal(respBody, &res)
			if err != nil {
				return res, fmt.Errorf("decoding the response (%d bytes): %w", len(respBody), err)
			}
		} else {
			// The caller gets the zero value without an error (unchanged behaviour); worth noticing.
			log.Warnf("HTTP %s response is not valid JSON (%d bytes), using an empty result", method, len(respBody))
		}
	}

	return res, nil
}

// withoutURL drops the request URL from a *url.Error returned by the HTTP client; the URL may contain a query string or a webhook secret.
func withoutURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("%s request: %w", ue.Op, ue.Err)
	}
	return err
}

// GetAPI sends an HTTP GET request to the given URL and returns the generic response body
func GetAPI[R any](url string, headers map[string]string) (res R, err error) {
	var noBody struct{}
	return httpRequest[R, struct{}]("GET", url, headers, noBody)
}

// PostAPI sends an HTTP POST request to the given URL and returns the generic response body
func PostAPI[R any, T any](url string, headers map[string]string, data T) (res R, err error) {
	return httpRequest[R, T]("POST", url, headers, data)
}

// DeleteAPI sends an HTTP DELETE request to the given URL and returns the generic response body
func DeleteAPI[R any](url string, headers map[string]string) (res R, err error) {
	var noBody struct{}
	return httpRequest[R, struct{}]("DELETE", url, headers, noBody)
}

// PutAPI sends an HTTP PUT request to the given URL and returns the generic response body
func PutAPI[R any, T any](url string, headers map[string]string, data T) (res R, err error) {
	return httpRequest[R, T]("PUT", url, headers, data)
}

// StructToQuery is a generic helper that converts a struct to a query string and joins it with baseURL
func StructToQuery(baseURL string, params interface{}) (string, error) {
	v := reflect.ValueOf(params)
	t := v.Type()

	// Check whether a struct was passed in
	if t.Kind() != reflect.Struct {
		return "", fmt.Errorf("params must be a struct")
	}

	values := url.Values{}

	// Iterate over the struct fields
	for i := 0; i < v.NumField(); i++ {
		field := t.Field(i)
		tag := field.Tag.Get("url")
		if tag == "" {
			continue // skip fields without a `url` tag
		}

		fieldValue := v.Field(i)

		// Skip zero-value fields
		if isZeroValue(fieldValue) {
			continue
		}

		// Add the query parameter according to the field type
		switch fieldValue.Kind() {
		case reflect.String:
			values.Add(tag, fieldValue.String())
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
			values.Add(tag, strconv.FormatInt(fieldValue.Int(), 10))
		case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
			values.Add(tag, strconv.FormatUint(fieldValue.Uint(), 10))
		case reflect.Float32, reflect.Float64:
			values.Add(tag, strconv.FormatFloat(fieldValue.Float(), 'f', -1, 64))
		case reflect.Bool:
			values.Add(tag, strconv.FormatBool(fieldValue.Bool()))
		default:
			continue // other types can be added as needed
		}
	}

	// Get the encoded query string
	queryString := values.Encode()

	// Add "?" only when there are query parameters
	if queryString != "" {
		return baseURL + "?" + queryString, nil
	}

	// If there are no query parameters, return baseURL directly
	return baseURL, nil
}

// Check whether the field is a zero value
func isZeroValue(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.String:
		return v.String() == ""
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return v.Int() == 0
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return v.Uint() == 0
	case reflect.Float32, reflect.Float64:
		return v.Float() == 0
	case reflect.Bool:
		return !v.Bool()
	default:
		return false
	}
}
