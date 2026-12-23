// Copyright © 2025 Ory Corp
// Modified by contributors to the Pocket ID fork.
// SPDX-License-Identifier: Apache-2.0

package jwt

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"time"

	"github.com/ory/x/errorsx"
)

var TimeFunc = time.Now

// ClockSkewLeeway is how far the clock of an issuer may be ahead of ours
const ClockSkewLeeway = 30 * time.Second

// MapClaims provides backwards compatible validations from jwt-go.
// It was taken from [here](https://raw.githubusercontent.com/form3tech-oss/jwt-go/master/map_claims.go).
//
// Claims type that uses the map[string]any for JSON decoding
// This is the default claims type if you don't supply one
type MapClaims map[string]any

// Compares the aud claim against cmp.
// If required is false, this method will return true if the value matches or is unset
func (m MapClaims) VerifyAudience(cmp string, req bool) bool {
	var aud []string
	switch v := m["aud"].(type) {
	case []string:
		aud = v
	case []any:
		for _, a := range v {
			vs, ok := a.(string)
			if !ok {
				return false
			}
			aud = append(aud, vs)
		}
	case string:
		aud = append(aud, v)
	default:
		return false
	}
	return verifyAud(aud, cmp, req)
}

// Compares the exp claim against cmp.
// If required is false, this method will return true if the value matches or is unset
func (m MapClaims) VerifyExpiresAt(cmp int64, req bool) bool {
	if v, ok := m.toInt64("exp"); ok {
		return verifyExp(v, cmp, req)
	}
	return !req
}

// Compares the iat claim against cmp.
// If required is false, this method will return true if the value matches or is unset
func (m MapClaims) VerifyIssuedAt(cmp int64, req bool) bool {
	if v, ok := m.toInt64("iat"); ok {
		return verifyIat(v, cmp, req)
	}
	return !req
}

// Compares the iss claim against cmp.
// If required is false, this method will return true if the value matches or is unset
func (m MapClaims) VerifyIssuer(cmp string, req bool) bool {
	iss, _ := m["iss"].(string)
	return verifyIss(iss, cmp, req)
}

// Compares the nbf claim against cmp.
// If required is false, this method will return true if the value matches or is unset
func (m MapClaims) VerifyNotBefore(cmp int64, req bool) bool {
	if v, ok := m.toInt64("nbf"); ok {
		return verifyNbf(v, cmp, req)
	}

	return !req
}

func (m MapClaims) toInt64(claim string) (int64, bool) {
	switch t := m[claim].(type) {
	case float64:
		return saturatingInt64(t), true
	case int64:
		return t, true
	case json.Number:
		v, err := t.Int64()
		if err == nil {
			return v, true
		}
		vf, err := t.Float64()
		if err != nil {
			return 0, false
		}

		return saturatingInt64(vf), true
	}
	return 0, false
}

// saturatingInt64 limits a float to the range of an int64, because converting one outside of it gives a different result on each CPU architecture
func saturatingInt64(f float64) int64 {
	switch {
	case f >= math.MaxInt64:
		return math.MaxInt64
	case f <= math.MinInt64:
		return math.MinInt64
	default:
		return int64(f)
	}
}

// Validates time based claims "exp, iat, nbf".
// The clock of the issuer may be ahead by up to ClockSkewLeeway.
// An expired token gets no leeway, because its ID is only stored until it expires and it could be used again.
// As well, if any of the above claims are not in the token, it will still
// be considered a valid claim.
func (m MapClaims) Valid() error {
	vErr := new(ValidationError)
	now := TimeFunc()
	latestStart := now.Add(ClockSkewLeeway).Unix()

	if !m.VerifyExpiresAt(now.Unix(), false) {
		vErr.Inner = errors.New("Token is expired")
		vErr.Errors |= ValidationErrorExpired
	}

	if !m.VerifyIssuedAt(latestStart, false) {
		vErr.Inner = errors.New("Token used before issued")
		vErr.Errors |= ValidationErrorIssuedAt
	}

	if !m.VerifyNotBefore(latestStart, false) {
		vErr.Inner = errors.New("Token is not valid yet")
		vErr.Errors |= ValidationErrorNotValidYet
	}

	if vErr.valid() {
		return nil
	}

	return vErr
}

// UnmarshalJSON decodes the claims into the map, with each JSON number that holds an integer decoded as an int64 and any other as a float64
func (m MapClaims) UnmarshalJSON(b []byte) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var mp map[string]any
	err := d.Decode(&mp)
	if err != nil {
		return errorsx.WithStack(err)
	}

	if len(mp) > 0 && m == nil {
		return errorsx.WithStack(errors.New("cannot decode claims into a nil map"))
	}

	for k, v := range mp {
		v, err := intOrFloatNumbers(v)
		if err != nil {
			return errorsx.WithStack(err)
		}

		m[k] = v
	}

	return nil
}

// intOrFloatNumbers replaces each json.Number in a decoded JSON value with an int64 when it holds an integer and a float64 otherwise
func intOrFloatNumbers(v any) (any, error) {
	switch t := v.(type) {
	case json.Number:
		i, err := strconv.ParseInt(string(t), 10, 64)
		if err == nil {
			return i, nil
		}

		f, err := strconv.ParseFloat(string(t), 64)
		if err != nil {
			return nil, err
		}

		// An integer in scientific notation, such as 1e3, is still an integer if it fits
		fi, fd := math.Modf(f)
		if fd == 0 && fi >= math.MinInt64 && fi < math.MaxInt64 {
			return int64(fi), nil
		}

		return f, nil

	case map[string]any:
		for k, e := range t {
			e, err := intOrFloatNumbers(e)
			if err != nil {
				return nil, err
			}

			t[k] = e
		}

		return t, nil

	case []any:
		for i, e := range t {
			e, err := intOrFloatNumbers(e)
			if err != nil {
				return nil, err
			}

			t[i] = e
		}

		return t, nil

	default:
		return v, nil
	}
}

func verifyAud(aud []string, cmp string, required bool) bool {
	if len(aud) == 0 {
		return !required
	}

	for _, a := range aud {
		if subtle.ConstantTimeCompare([]byte(a), []byte(cmp)) != 0 {
			return true
		}
	}
	return false
}

func verifyExp(exp int64, now int64, required bool) bool {
	if exp == 0 {
		return !required
	}
	return now <= exp
}

func verifyIat(iat int64, now int64, required bool) bool {
	if iat == 0 {
		return !required
	}
	return now >= iat
}

func verifyIss(iss string, cmp string, required bool) bool {
	if iss == "" {
		return !required
	}
	if subtle.ConstantTimeCompare([]byte(iss), []byte(cmp)) != 0 {
		return true
	} else {
		return false
	}
}

func verifyNbf(nbf int64, now int64, required bool) bool {
	if nbf == 0 {
		return !required
	}
	return now >= nbf
}
