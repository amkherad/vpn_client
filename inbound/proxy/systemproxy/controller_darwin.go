//go:build darwin

package systemproxy

import (
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"sync"
)

type macProxySettings struct{ service, kind, host, port, enabled string }
type macController struct {
	mu       sync.Mutex
	original []macProxySettings
}

func NewController() Controller { return &macController{} }

func networkSetup(args ...string) (string, error) {
	data, err := exec.Command("networksetup", args...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("networksetup %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(data)))
	}
	return strings.TrimSpace(string(data)), nil
}

func (c *macController) capture() error {
	if c.original != nil {
		return nil
	}
	list, err := networkSetup("-listallnetworkservices")
	if err != nil {
		return fmt.Errorf("list macOS network services: %w", err)
	}
	services := strings.Split(list, "\n")
	if len(services) < 2 {
		return errors.New("no macOS network services were found")
	}
	var captured []macProxySettings
	for _, service := range services[1:] {
		service = strings.TrimPrefix(strings.TrimSpace(service), "*")
		service = strings.TrimSpace(service)
		if service == "" {
			continue
		}
		for _, kind := range []string{"web", "secureweb"} {
			output, err := networkSetup("-get"+kind+"proxy", service)
			if err != nil {
				return fmt.Errorf("read macOS %s proxy for %q: %w", kind, service, err)
			}
			values := map[string]string{}
			for _, line := range strings.Split(output, "\n") {
				key, value, found := strings.Cut(line, ":")
				if found {
					values[strings.TrimSpace(key)] = strings.TrimSpace(value)
				}
			}
			if values["Enabled"] == "" {
				continue
			}
			port := values["Port"]
			if _, err := strconv.Atoi(port); err != nil {
				port = "0"
			}
			captured = append(captured, macProxySettings{service: service, kind: kind, host: values["Server"], port: port, enabled: values["Enabled"]})
		}
	}
	if len(captured) == 0 {
		return errors.New("no macOS network services were found")
	}
	c.original = captured
	return nil
}

func (c *macController) setAll(host, port string, enabled bool) error {
	for _, setting := range c.original {
		if _, err := networkSetup("-set"+setting.kind+"proxy", setting.service, host, port); err != nil {
			return err
		}
		state := "off"
		if enabled {
			state = "on"
		}
		if _, err := networkSetup("-set"+setting.kind+"proxystate", setting.service, state); err != nil {
			return err
		}
	}
	return nil
}

func (c *macController) Set(host string, port uint16) error {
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
	if err := c.setAll(host, portText, true); err != nil {
		_ = c.restoreLocked()
		return fmt.Errorf("set macOS system proxy: %w", err)
	}
	return nil
}

func (c *macController) restoreLocked() error {
	var errs []error
	for _, setting := range c.original {
		if _, err := networkSetup("-set"+setting.kind+"proxy", setting.service, setting.host, setting.port); err != nil {
			errs = append(errs, err)
		}
		state := "off"
		if setting.enabled == "Yes" {
			state = "on"
		}
		if _, err := networkSetup("-set"+setting.kind+"proxystate", setting.service, state); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (c *macController) Restore() error {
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
