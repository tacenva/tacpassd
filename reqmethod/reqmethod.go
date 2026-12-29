package reqmethod

import (
	"net/http"
	"strings"
)

const Query = "QUERY"

var allowedMethods = map[string]struct{}{
	http.MethodGet:     {},
	http.MethodPost:    {},
	http.MethodOptions: {},
	http.MethodPatch:   {},
	Query:              {},
}

func RequireMethod(
	w http.ResponseWriter,
	r *http.Request,
	methods ...string,
) bool {
	allowed := make([]string, 0, len(methods))

	for _, method := range methods {
		if _, ok := allowedMethods[method]; !ok {
			http.Error(
				w,
				"unsupported method",
				http.StatusBadRequest,
			)
			return false
		}

		allowed = append(allowed, method)

		if r.Method == method {
			return true
		}
	}

	w.Header().Set("Allow", strings.Join(allowed, ", "))
	http.Error(
		w,
		"method not allowed",
		http.StatusMethodNotAllowed,
	)

	return false
}
