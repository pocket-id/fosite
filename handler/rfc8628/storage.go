// Copyright © 2025 Ory Corp
// Modified by contributors to the Pocket ID fork.
// SPDX-License-Identifier: Apache-2.0

package rfc8628

import (
	"context"

	"github.com/pocket-id/fosite/v2"
)

// DeviceAuthStorage handles the device auth session storage
type DeviceAuthStorage interface {
	// CreateDeviceAuthSession stores the device auth request session.
	CreateDeviceAuthSession(ctx context.Context, deviceCodeSignature, userCodeSignature string, request fosite.DeviceRequester) (err error)

	// GetDeviceCodeSession hydrates the session based on the given device code and returns the device request.
	// If the device code has been invalidated with `InvalidateDeviceCodeSession`, this
	// method should return the ErrInvalidatedDeviceCode error.
	//
	// Make sure to also return the fosite.Requester value when returning the fosite.ErrInvalidatedDeviceCode error!
	GetDeviceCodeSession(ctx context.Context, signature string, session fosite.Session) (request fosite.DeviceRequester, err error)

	// InvalidateDeviceCodeSession is called when a device code is being used. The state of the device
	// code should be set to invalid and consecutive requests to GetDeviceCodeSession should return the
	// ErrInvalidatedDeviceCode error.
	//
	// It must be a compare-and-set: when the device code is already invalidated it MUST return
	// ErrInvalidatedDeviceCode, inside a real transaction, instead of succeeding a second time. Two polls that
	// redeem the same device code at the same time would otherwise both get tokens.
	InvalidateDeviceCodeSession(ctx context.Context, signature string) (err error)
}

type DeviceAuthStorageProvider interface {
	DeviceAuthStorage() DeviceAuthStorage
}
