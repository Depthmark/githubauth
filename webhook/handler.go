package webhook

import (
	"errors"
	"fmt"
	"net/http"
)

// ErrMethod marks a request with a method other than POST. Answer 405.
var ErrMethod = errors.New("webhook method is not POST")

// DeliveryFunc handles a verified delivery and writes the response, such as
// 202 once the delivery is queued. GitHub waits 10 seconds for it.
type DeliveryFunc func(w http.ResponseWriter, r *http.Request, d Delivery)

// RefusalFunc writes the response to a refused request: status is 400, 401,
// 405, 413 or 415, and err says why, for the log rather than the client. If
// it writes nothing, the Handler answers status with no body.
type RefusalFunc func(w http.ResponseWriter, r *http.Request, status int, err error)

// Handler is the http.Handler of a webhook endpoint. It refuses a method
// other than POST, verifies each delivery, answers a verified ping with 200,
// and passes every other verified delivery to the service. It writes no
// response body: the service's functions write each one, so the service
// keeps its error format and its trace IDs.
type Handler struct {
	verifier *Verifier
	deliver  DeliveryFunc
	refuse   RefusalFunc
}

// NewHandler returns a Handler that verifies with v, passes each verified
// delivery to deliver, and each refusal to refuse. It refuses a nil
// argument with ErrInvalidConfig.
func NewHandler(v *Verifier, deliver DeliveryFunc, refuse RefusalFunc) (*Handler, error) {
	switch {
	case v == nil:
		return nil, fmt.Errorf("%w: the verifier is nil", ErrInvalidConfig)
	case deliver == nil:
		return nil, fmt.Errorf("%w: the delivery function is nil", ErrInvalidConfig)
	case refuse == nil:
		return nil, fmt.Errorf("%w: the refusal function is nil", ErrInvalidConfig)
	}
	return &Handler{verifier: v, deliver: deliver, refuse: refuse}, nil
}

// ServeHTTP implements http.Handler.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		h.refuseWith(w, r, http.StatusMethodNotAllowed, fmt.Errorf("%w (got %s)", ErrMethod, quote(r.Method)))
		return
	}
	if r.Body != nil {
		// Given w, the reader tells the server to close the connection
		// after an oversize body instead of draining it.
		r.Body = http.MaxBytesReader(w, r.Body, h.verifier.maxBodyBytes)
	}
	d, err := h.verifier.Verify(r)
	if err != nil {
		h.refuseWith(w, r, statusOf(err), err)
		return
	}
	if d.Event == "ping" {
		w.WriteHeader(http.StatusOK)
		return
	}
	h.deliver(w, r, d)
}

// refuseWith calls the service's RefusalFunc, then answers status itself if
// the function wrote nothing: net/http would otherwise answer 200.
func (h *Handler) refuseWith(w http.ResponseWriter, r *http.Request, status int, err error) {
	tw := &trackingWriter{ResponseWriter: w}
	h.refuse(tw, r, status, err)
	if !tw.wrote {
		w.WriteHeader(status)
	}
}

// statusOf maps an error from Verify to its HTTP status.
func statusOf(err error) int {
	switch {
	case errors.Is(err, ErrSignature):
		return http.StatusUnauthorized
	case errors.Is(err, ErrTooLarge):
		return http.StatusRequestEntityTooLarge
	case errors.Is(err, ErrContentType):
		return http.StatusUnsupportedMediaType
	default:
		return http.StatusBadRequest
	}
}

// trackingWriter records whether a response was started.
type trackingWriter struct {
	http.ResponseWriter
	wrote bool
}

func (t *trackingWriter) WriteHeader(status int) {
	t.wrote = true
	t.ResponseWriter.WriteHeader(status)
}

func (t *trackingWriter) Write(b []byte) (int, error) {
	t.wrote = true
	return t.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach the server's writer.
func (t *trackingWriter) Unwrap() http.ResponseWriter { return t.ResponseWriter }
