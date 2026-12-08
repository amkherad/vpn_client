//go:build linux

package startup

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const desktopFileName = "vpn-client.desktop"

func platformEnabled() (bool, error) {
	path, err := desktopFilePath()
	if err != nil {
		return false, err
	}
	_, err = os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("inspect desktop autostart entry: %w", err)
	}
	return true, nil
}

func platformSetEnabled(enabled bool) error {
	path, err := desktopFilePath()
	if err != nil {
		return err
	}
	if !enabled {
		err := os.Remove(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("remove desktop autostart entry: %w", err)
		}
		return nil
	}

	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate application executable: %w", err)
	}
	executable, err = filepath.Abs(executable)
	if err != nil {
		return fmt.Errorf("resolve application executable path: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create desktop autostart directory: %w", err)
	}
	contents := "[Desktop Entry]\nType=Application\nName=VPN Client\nComment=VPN Client desktop application\nExec=" + quoteDesktopArg(executable) + "\nTryExec=" + quoteDesktopArg(executable) + "\nTerminal=false\nX-GNOME-Autostart-enabled=true\n"
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		return fmt.Errorf("write desktop autostart entry: %w", err)
	}
	return nil
}

func desktopFilePath() (string, error) {
	configDir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("locate user configuration directory: %w", err)
	}
	return filepath.Join(configDir, "autostart", desktopFileName), nil
}

func quoteDesktopArg(value string) string {
	escaped := strings.NewReplacer("\\", "\\\\", "\"", "\\\"", "\x60", "\\\x60", "$", "\\$").Replace(value)
	return "\"" + escaped + "\""
}
