//go:build linux

package systemproxy

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"sync"
)

const gnomeProxySchema = "org.gnome.system.proxy"

type gsetting struct{ schema, key, value string }
type linuxController struct {
	mu       sync.Mutex
	original []gsetting
}

func NewController() Controller { return &linuxController{} }

func runGSettings(args ...string) (string, error) {
	data, err := exec.Command("gsettings", args...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("gsettings %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(data)))
	}
	return strings.TrimSpace(string(data)), nil
}

func (c *linuxController) capture() error {
	if c.original != nil {
		return nil
	}
	keys := []gsetting{{gnomeProxySchema, "mode", ""}, {gnomeProxySchema + ".http", "host", ""}, {gnomeProxySchema + ".http", "port", ""}, {gnomeProxySchema + ".https", "host", ""}, {gnomeProxySchema + ".https", "port", ""}}
	for i := range keys {
		value, err := runGSettings("get", keys[i].schema, keys[i].key)
		if err != nil {
			return fmt.Errorf("read GNOME system proxy settings (GNOME-compatible desktop required): %w", err)
		}
		keys[i].value = value
	}
	c.original = keys
	return nil
}

func (c *linuxController) Set(host string, port uint16) error {
	address, err := validate(host, port)
	if err != nil {
		return err
	}
	host, portText, err := splitAddress(address)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.capture(); err != nil {
		return err
	}
	updates := []gsetting{{gnomeProxySchema, "mode", "'manual'"}, {gnomeProxySchema + ".http", "host", fmt.Sprintf("%q", host)}, {gnomeProxySchema + ".http", "port", portText}, {gnomeProxySchema + ".https", "host", fmt.Sprintf("%q", host)}, {gnomeProxySchema + ".https", "port", portText}}
	for _, value := range updates {
		if _, err := runGSettings("set", value.schema, value.key, value.value); err != nil {
			_ = c.restoreLocked()
			return fmt.Errorf("set GNOME system proxy: %w", err)
		}
	}
	return nil
}

func (c *linuxController) restoreLocked() error {
	var errs []error
	for _, value := range c.original {
		if _, err := runGSettings("set", value.schema, value.key, value.value); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (c *linuxController) Restore() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.original == nil {
		return nil
	}
	if err := c.restoreLocked(); err != nil {
		return err
	}
	c.original = nil
	return nil
}
