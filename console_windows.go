//go:build windows

package main

import (
	"os"
	"syscall"

	"golang.org/x/sys/windows"
)

func enableConsole() error {
	proc := syscall.NewLazyDLL("kernel32.dll").NewProc("AllocConsole")
	if result, _, callErr := proc.Call(); result == 0 {
		return callErr
	}
	stdout, err := windows.GetStdHandle(windows.STD_OUTPUT_HANDLE)
	if err != nil {
		return err
	}
	stderr, err := windows.GetStdHandle(windows.STD_ERROR_HANDLE)
	if err != nil {
		return err
	}
	os.Stdout = os.NewFile(uintptr(stdout), "stdout")
	os.Stderr = os.NewFile(uintptr(stderr), "stderr")
	return nil
}
