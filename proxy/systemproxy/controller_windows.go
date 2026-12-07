//go:build windows

package systemproxy

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const internetSettingsPath = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

type registryValue struct {
	data    []byte
	typeID  uint32
	present bool
}

type windowsController struct {
	mu       sync.Mutex
	key      registry.Key
	original map[string]registryValue
}

func NewController() Controller { return &windowsController{} }

func (c *windowsController) open() error {
	if c.key != 0 {
		return nil
	}
	key, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsPath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("open Windows Internet Settings: %w", err)
	}
	c.key = key
	return nil
}

func (c *windowsController) capture() error {
	if c.original != nil {
		return nil
	}
	if err := c.open(); err != nil {
		return err
	}
	original := make(map[string]registryValue)
	for _, name := range []string{"ProxyEnable", "ProxyServer", "ProxyOverride", "AutoConfigURL", "AutoDetect"} {
		size, valueType, err := c.key.GetValue(name, nil)
		if err != nil {
			if errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) {
				original[name] = registryValue{}
				continue
			}
			return fmt.Errorf("read Windows proxy setting %s: %w", name, err)
		}
		data := make([]byte, size)
		if size > 0 {
			_, _, err = c.key.GetValue(name, data)
			if err != nil {
				return fmt.Errorf("read Windows proxy setting %s: %w", name, err)
			}
		}
		original[name] = registryValue{data: data, typeID: valueType, present: true}
	}
	c.original = original
	return nil
}

func (c *windowsController) Set(host string, port uint16) error {
	address, err := validate(host, port)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.capture(); err != nil {
		return err
	}
	apply := func(err error) error {
		if err == nil {
			return nil
		}
		rollbackErr := c.restoreLocked()
		return errors.Join(err, rollbackErr)
	}
	if err := c.key.SetDWordValue("ProxyEnable", 1); err != nil {
		return apply(fmt.Errorf("enable Windows proxy: %w", err))
	}
	if err := c.key.SetStringValue("ProxyServer", "http="+address+";https="+address); err != nil {
		return apply(fmt.Errorf("set Windows proxy address: %w", err))
	}
	if err := c.key.SetStringValue("ProxyOverride", "<local>;localhost;127.0.0.1;[::1]"); err != nil {
		return apply(fmt.Errorf("set Windows proxy bypass list: %w", err))
	}
	_ = c.key.DeleteValue("AutoConfigURL")
	if err := c.key.SetDWordValue("AutoDetect", 0); err != nil {
		return apply(fmt.Errorf("disable Windows proxy autodiscovery: %w", err))
	}
	return apply(notifyWindowsProxyChange())
}

func (c *windowsController) restoreLocked() error {
	if c.original == nil {
		return nil
	}
	var errs []error
	for name, value := range c.original {
		if value.present {
			if err := setRegistryValue(c.key, name, value.typeID, value.data); err != nil {
				errs = append(errs, fmt.Errorf("restore Windows proxy setting %s: %w", name, err))
			}
		} else if err := c.key.DeleteValue(name); err != nil && !errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) {
			errs = append(errs, fmt.Errorf("remove Windows proxy setting %s: %w", name, err))
		}
	}
	if err := notifyWindowsProxyChange(); err != nil {
		errs = append(errs, err)
	}
	if len(errs) == 0 {
		c.original = nil
	}
	return errors.Join(errs...)
}

func setRegistryValue(key registry.Key, name string, valueType uint32, data []byte) error {
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	dll := windows.NewLazySystemDLL("advapi32.dll")
	proc := dll.NewProc("RegSetValueExW")
	if err := dll.Load(); err != nil {
		return err
	}
	var dataPtr uintptr
	if len(data) != 0 {
		dataPtr = uintptr(unsafe.Pointer(&data[0]))
	}
	result, _, _ := proc.Call(uintptr(key), uintptr(unsafe.Pointer(namePtr)), 0, uintptr(valueType), dataPtr, uintptr(len(data)))
	runtime.KeepAlive(namePtr)
	runtime.KeepAlive(data)
	if result != 0 {
		return syscall.Errno(result)
	}
	return nil
}

func (c *windowsController) Restore() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	err := c.restoreLocked()
	if err == nil && c.key != 0 {
		_ = c.key.Close()
		c.key = 0
	}
	return err
}

func notifyWindowsProxyChange() error {
	dll := windows.NewLazySystemDLL("wininet.dll")
	proc := dll.NewProc("InternetSetOptionW")
	if err := dll.Load(); err != nil {
		return err
	}
	for _, option := range []uintptr{39, 37} { // SETTINGS_CHANGED, then REFRESH
		ok, _, callErr := proc.Call(0, option, 0, 0)
		if ok == 0 && callErr != syscall.Errno(0) {
			return fmt.Errorf("notify Windows proxy change: %w", callErr)
		}
	}
	return nil
}
