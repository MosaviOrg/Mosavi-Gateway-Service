package model

import (
	"encoding/json"
	"net/http"

	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/log"
)

type Response struct {
	Data interface{} `json:"data"`
	Msg  string      `json:"msg"`
	Code int         `json:"code"`
}

type Empty struct{}

type ResponseWriterWrapper struct {
	http.ResponseWriter
	StatusCode int
}

func NewResponseWriterWrapper(w http.ResponseWriter) *ResponseWriterWrapper {
	// The default status code is 200 OK
	return &ResponseWriterWrapper{ResponseWriter: w, StatusCode: http.StatusOK}
}

func (rw *ResponseWriterWrapper) WriteHeader(code int) {
	rw.StatusCode = code
	rw.ResponseWriter.WriteHeader(code)
}

// WriteResponseWithStatus writes the HTTP status and the body code separately (business codes such as 7650 cannot be used as the HTTP status).
func WriteResponseWithStatus(wrapper *ResponseWriterWrapper, httpStatus int, res Response) error {
	wrapper.Header().Set("Content-Type", "application/json")
	wrapper.WriteHeader(httpStatus)
	if res.Data == nil {
		res.Data = Empty{}
	}
	responseBytes, err := json.Marshal(res)
	if err != nil {
		log.Errorf("Failed to marshal response: %v", err)
		return err
	}
	if _, err = wrapper.Write(responseBytes); err != nil {
		// The client went away. Not returned: Caddy would log it as a server error (ERROR), with the client's
		// address in the error text.
		log.Debugf("response not written: %v", log.SafeErr(err))
		return nil
	}
	return nil
}

func WriteResponse(wrapper *ResponseWriterWrapper, res Response) error {
	wrapper.Header().Set("Content-Type", "application/json")
	if res.Code == 0 {
		wrapper.WriteHeader(http.StatusOK) // this updates wrapper.StatusCode
	} else {
		wrapper.WriteHeader(res.Code) // this updates wrapper.StatusCode
	}

	if res.Data == nil || res.Data == "" {
		res.Data = Empty{}
	}
	responseBytes, err := json.Marshal(res)
	if err != nil {
		log.Errorf("Failed to marshal response: %v", err)
		return err
	}
	if _, err = wrapper.Write(responseBytes); err != nil {
		// The client went away. Not returned: Caddy would log it as a server error (ERROR), with the client's
		// address in the error text.
		log.Debugf("response not written: %v", log.SafeErr(err))
		return nil
	}
	return nil
}
