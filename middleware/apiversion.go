package middleware

import (
	"context"
	"net/http"
	"strconv"
	"strings"
)

const (
	Version       = "v2"
	VersionHeader = "Tacenva-API-Version"
	minVersion    = 2
)

type apiVersionKey struct{}

func GetAPIVersion(r *http.Request) string {
	version := r.Header.Get(VersionHeader)
	if version == "" {
		return Version
	}

	return version
}

func IsSupportedVersion(version string) bool {
	version = strings.TrimSpace(version)

	if !strings.HasPrefix(version, "v") {
		return false
	}

	number, err := strconv.Atoi(strings.TrimPrefix(version, "v"))
	if err != nil {
		return false
	}

	return number >= minVersion
}

func WithAPIVersion(next http.Handler) http.Handler {
	return http.HandlerFunc(func(
		w http.ResponseWriter,
		r *http.Request,
	) {
		version := GetAPIVersion(r)

		if !IsSupportedVersion(version) {
			http.Error(
				w,
				"unsupported API version",
				http.StatusBadRequest,
			)
			return
		}

		ctx := context.WithValue(
			r.Context(),
			apiVersionKey{},
			version,
		)

		next.ServeHTTP(
			w,
			r.WithContext(ctx),
		)
	})
}

func APIVersionFromContext(ctx context.Context) string {
	version, _ := ctx.Value(apiVersionKey{}).(string)
	if version == "" {
		return Version
	}

	return version
}
