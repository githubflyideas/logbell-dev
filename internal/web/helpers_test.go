package web

import (
	"context"
	"encoding/json"
	"net/http/httptest"
)

type recorder struct{ *httptest.ResponseRecorder }

func newRecorder() recorder { return recorder{httptest.NewRecorder()} }

func (r recorder) json() map[string]any {
	var m map[string]any
	json.Unmarshal(r.Body.Bytes(), &m)
	return m
}

func contextDeadline() error { return context.DeadlineExceeded }
