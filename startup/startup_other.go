//go:build !windows && !darwin && !linux

package startup

func platformEnabled() (bool, error) { return false, ErrUnsupported }

func platformSetEnabled(bool) error { return ErrUnsupported }
