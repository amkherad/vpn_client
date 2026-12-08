//go:build !windows && !darwin && !linux

package systemproxy

type unsupportedController struct{}

func NewController() Controller                        { return unsupportedController{} }
func (unsupportedController) Set(string, uint16) error { return ErrUnsupported }
func (unsupportedController) Restore() error           { return nil }
