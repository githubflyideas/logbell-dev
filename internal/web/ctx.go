package web

import (
	"context"
	"net/http"

	"github.com/githubflyideas/logbell/internal/auth"
)

func contextWith(r *http.Request, s *auth.Session) context.Context {
	return context.WithValue(r.Context(), ctxKey{}, s)
}
