package apicontext

import (
	"context"
	"net/http"

	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/log"
	"github.com/google/uuid"
)

type ApiContext struct {
	context.Context
	TraceId     string
	RootTraceId string
}

// NewApiContext creates an ApiContext from an HTTP request
// It prefers the Trace-Id header as TraceId and Root-Trace-Id as RootTraceId
// and generates a new UUID when they are absent
// Note: this function only reads the TraceId from the request or generates it; it does not write it to any headers
// (WriteTraceIdsToRequest sets them on the request that is forwarded upstream)
func NewApiContext(r *http.Request) *ApiContext {
	if r != nil {
		traceId := r.Header.Get("Trace-Id")
		rootTraceId := r.Header.Get("Root-Trace-Id")

		if traceId == "" {
			// If there is no Trace-Id, generate a new one
			traceId = uuid.NewString()
		}
		if rootTraceId == "" {
			// If there is no Root-Trace-Id, use traceId as rootTraceId
			rootTraceId = traceId
		}

		return &ApiContext{
			Context:     r.Context(),
			TraceId:     traceId,
			RootTraceId: rootTraceId,
		}
	}

	traceId := uuid.NewString()
	return &ApiContext{
		Context:     context.Background(),
		TraceId:     traceId,
		RootTraceId: traceId,
	}
}

// New creates a new ApiContext with a Background context and a newly generated UUID
func New() *ApiContext {
	traceId := uuid.NewString()
	return &ApiContext{
		Context:     context.Background(),
		TraceId:     traceId,
		RootTraceId: traceId,
	}
}

// Trace creates a child ApiContext that keeps RootTraceId and the parent TraceId and generates a new TraceId
func (ctx *ApiContext) Trace() *ApiContext {
	traceId, err := uuid.NewUUID()
	if err != nil {
		log.Warnf("uuid v1 failed, using v4 for the trace id: %v", err)
		traceId = uuid.New() // generate the UUID with the fallback method
	}
	return &ApiContext{
		Context:     ctx.Context,
		TraceId:     traceId.String(),
		RootTraceId: ctx.RootTraceId, // keep RootTraceId
	}
}

// GetTraceId returns the current TraceId
func (ctx *ApiContext) GetTraceId() string {
	return ctx.TraceId
}

// GetRootTraceId returns the root TraceId
func (ctx *ApiContext) GetRootTraceId() string {
	return ctx.RootTraceId
}

// WriteTraceIdsToRequest writes TraceId and RootTraceId into the request headers
// Used to pass these IDs when the gateway forwards the request to downstream servers
func (ctx *ApiContext) WriteTraceIdsToRequest(r *http.Request) {
	r.Header.Set("Trace-Id", ctx.TraceId)
	r.Header.Set("Root-Trace-Id", ctx.RootTraceId)
}
