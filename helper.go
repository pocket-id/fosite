// Copyright © 2025 Ory Corp
// Modified by contributors to the Pocket ID fork.
// SPDX-License-Identifier: Apache-2.0

package fosite

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/ory/x/errorsx"
)

// StringInSlice returns true if needle exists in haystack
func StringInSlice(needle string, haystack []string) bool {
	return slices.ContainsFunc(haystack, func(s string) bool {
		return strings.EqualFold(s, needle)
	})
}

func RemoveEmpty(args []string) (ret []string) {
	for _, v := range args {
		v = strings.TrimSpace(v)
		if v != "" {
			ret = append(ret, v)
		}
	}
	return
}

const (
	// maxListParameterValues is far more than any client needs, because every requested scope is compared with every scope of the client
	maxListParameterValues = 256
	// maxListParameterLength bounds the values too, because the scope strategies split them into their parts
	maxListParameterLength = 32 << 10
)

// splitListParameter returns the values of a space-delimited request parameter, which it only splits after checking its size
func splitListParameter(form url.Values, name string) (Arguments, error) {
	value := form.Get(name)
	if len(value) > maxListParameterLength || strings.Count(value, " ") >= maxListParameterValues {
		return nil, errorsx.WithStack(ErrInvalidRequest.WithHintf("The '%s' parameter has too many values or is too long.", name))
	}
	return RemoveEmpty(strings.Split(value, " ")), nil
}

// parseRequestForm parses the parameters of a request to an endpoint that accepts both GET and POST
// The parameters of a GET request are only in its URL, but ParseMultipartForm would also read them from a multipart body
func parseRequestForm(r *http.Request) error {
	if r.Method == http.MethodGet {
		// Malformed parameters are skipped, like ParseMultipartForm does for a request without a multipart body
		_ = r.ParseForm()
		return nil
	}

	err := r.ParseMultipartForm(1 << 20)
	if err != nil && err != http.ErrNotMultipart {
		return err
	}
	return nil
}

// removeDuplicates keeps the first occurrence of every argument
// It looks them up in a set, because an unauthenticated request can carry thousands of scopes and comparing all of them with each other takes quadratic time
func removeDuplicates(args Arguments) (ret Arguments) {
	seen := make(map[string]struct{}, len(args))
	for _, arg := range args {
		if _, ok := seen[arg]; !ok {
			seen[arg] = struct{}{}
			ret = append(ret, arg)
		}
	}
	return ret
}

// EscapeJSONString does a poor man's JSON encoding. Useful when we do not want to use full JSON encoding
// because we just had an error doing the JSON encoding. The characters that MUST be escaped: quotation mark,
// reverse solidus, and the control characters (U+0000 through U+001F).
// See: https://tools.ietf.org/html/std90#section-7
func EscapeJSONString(str string) string {
	// Escape reverse solidus.
	str = strings.ReplaceAll(str, `\`, `\\`)
	// Escape control characters.
	for r := rune(0); r < ' '; r++ {
		str = strings.ReplaceAll(str, string(r), fmt.Sprintf(`\u%04x`, r))
	}
	// Escape quotation mark.
	str = strings.ReplaceAll(str, `"`, `\"`)
	return str
}
