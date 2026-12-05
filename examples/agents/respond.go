package main

// respond.go writes responses. App errors are {"error": "..."}; library
// errors go through authhttp.Error, which writes the library's problem
// document with its code, title, fix, and challenge.

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"strconv"

	"tensile.tools/auth/authhttp"
)

// writeJSON writes v as JSON with status.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		return // the client went away; nobody is left to tell
	}
}

// apiError writes an app error.
func apiError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// writeProblem writes an error from the library as its problem document.
func writeProblem(w http.ResponseWriter, r *http.Request, err error) {
	authhttp.Error(w, r, err)
}

// serverError logs err and writes a 500 that doesn't reveal it.
func (a *App) serverError(w http.ResponseWriter, r *http.Request, err error) {
	a.log.ErrorContext(r.Context(), "request failed",
		slog.String("route", r.Pattern), slog.String("error", err.Error()))
	apiError(w, http.StatusInternalServerError, "something went wrong; the server log has the details")
}

// pathID parses the path value name as a row ID.
func pathID(r *http.Request, name string) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue(name), 10, 64)
	return id, err == nil && id > 0
}

// slogError is the log attribute for err.
func slogError(err error) slog.Attr { return slog.String("error", err.Error()) }
