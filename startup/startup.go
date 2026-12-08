package startup

import "errors"

var ErrUnsupported = errors.New("run at system startup is not supported on this platform")

// Enabled reports whether this user has configured the application to start at login.
func Enabled() (bool, error) {
	return platformEnabled()
}

// SetEnabled changes the current user's login startup configuration.
func SetEnabled(enabled bool) error {
	return platformSetEnabled(enabled)
}
