package middleware

import (
	"context"
	"net/http"
)

const (
	Version       = "v2"
	VersionHeader = "Tacenva-API-Version"
)

type apiVersionKey struct{}

func GetAPIVersion(r *http.Request) string {
	version := r.Header.Get(VersionHeader)
	if version == "" {
		return "v1"
	}

	return version
}

func WithAPIVersion(next http.Handler) http.Handler {
	return http.HandlerFunc(func(
		w http.ResponseWriter,
		r *http.Request,
	) {
		version := GetAPIVersion(r)

		ctx := context.WithValue(
			r.Context(),
			apiVersionKey{},
			version,
		)

		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func APIVersionFromContext(ctx context.Context) string {
	version, _ := ctx.Value(apiVersionKey{}).(string)
	if version == "" {
		return "v1"
	}

	return version
}
