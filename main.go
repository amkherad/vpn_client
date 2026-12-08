package main

import (
	"embed"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"sync"

	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"
)

//go:embed web assets/logo.svg assets/tray-icon.png
var appFiles embed.FS

func main() {
	console := consumeConsoleFlag()
	if console {
		if err := enableConsole(); err != nil {
			_, _ = os.Stderr.WriteString("could not open console: " + err.Error() + "\n")
			os.Exit(1)
		}
	}

	logBuffer := NewLogBuffer(DefaultLogCapacity)
	handlers := []slog.Handler{NewRingLogHandler(logBuffer)}
	if console {
		handlers = append(handlers, slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	logger := slog.New(NewMultiLogHandler(handlers...)).With("component", "app")
	slog.SetDefault(logger)
	logger.Info("application starting", "console_enabled", console)

	assets, err := fs.Sub(appFiles, "web")
	if err != nil {
		logger.Error("could not load embedded interface", "error", err)
		os.Exit(1)
	}
	trayIcon, err := appFiles.ReadFile("assets/tray-icon.png")
	if err != nil {
		logger.Error("could not load application icon", "error", err)
		os.Exit(1)
	}
	webAssetHandler := application.AssetFileServerFS(assets)

	service := NewUIService(NewApp(NewUnavailableTunnelProvider(), logger.With("component", "tunnel")), logBuffer, logger.With("component", "ui"))
	var windowMu sync.Mutex
	var window *application.WebviewWindow
	pendingWindowActivation := false
	var trayEnabledMu sync.RWMutex
	trayEnabled := true
	showWindow := func() {
		windowMu.Lock()
		defer windowMu.Unlock()
		if window == nil {
			pendingWindowActivation = true
			return
		}
		window.Restore()
		window.Show()
		window.Focus()
	}

	app := application.New(application.Options{
		Name:        "VPN Client",
		Description: "Cross-platform VPN client",
		Services: []application.Service{
			application.NewService(service),
		},
		Assets: application.AssetOptions{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/logo.svg" {
					w.Header().Set("Content-Type", "image/svg+xml")
					logo, readErr := appFiles.ReadFile("assets/logo.svg")
					if readErr != nil {
						http.Error(w, "logo unavailable", http.StatusInternalServerError)
						return
					}
					_, _ = w.Write(logo)
					return
				}
				webAssetHandler.ServeHTTP(w, r)
			}),
		},
		Mac: application.MacOptions{
			ApplicationShouldTerminateAfterLastWindowClosed: false,
		},
		Icon: trayIcon,
		SingleInstance: &application.SingleInstanceOptions{
			UniqueID: "com.thevpnproject.vpnclient",
			OnSecondInstanceLaunch: func(application.SecondInstanceData) {
				logger.Info("another launch requested; focusing the existing window")
				showWindow()
			},
		},
	})

	windowMu.Lock()
	window = app.Window.NewWithOptions(application.WebviewWindowOptions{
		Title:            "VPN Client",
		Width:            1080,
		Height:           800,
		MinWidth:         360,
		MinHeight:        600,
		MaxWidth:         1220,
		BackgroundColour: application.NewRGB(245, 248, 246),
		URL:              "/",
	})
	activatePendingWindow := pendingWindowActivation
	pendingWindowActivation = false
	windowMu.Unlock()
	if activatePendingWindow {
		showWindow()
	}
	window.RegisterHook(events.Common.WindowClosing, func(event *application.WindowEvent) {
		trayEnabledMu.RLock()
		keepRunning := trayEnabled
		trayEnabledMu.RUnlock()
		if keepRunning {
			window.Hide()
			event.Cancel()
			return
		}
		logger.Info("main window closed with tray disabled; exiting application")
		event.Cancel()
		go app.Quit()
	})

	tray := app.SystemTray.New().SetIcon(trayIcon)
	tray.SetTooltip("VPN Client")
	trayMenu := app.NewMenu()
	trayMenu.Add("Open VPN Client").OnClick(func(*application.Context) { showWindow() })
	trayMenu.Add("Quit").OnClick(func(*application.Context) { app.Quit() })
	tray.SetMenu(trayMenu)
	tray.OnClick(func() { showWindow() })
	service.trayPreferenceMu.Lock()
	service.applyTrayPreference = func(enabled bool) {
		trayEnabledMu.Lock()
		trayEnabled = enabled
		trayEnabledMu.Unlock()
		if enabled {
			tray.Show()
		} else {
			tray.Hide()
		}
	}
	service.trayPreferenceMu.Unlock()

	runErr := app.Run()
	service.close()
	if runErr != nil {
		logger.Error("application exited with an error", "error", runErr)
		os.Exit(1)
	}
	logger.Info("application stopped")
}

func consumeConsoleFlag() bool {
	args := []string{os.Args[0]}
	requested := false
	for _, arg := range os.Args[1:] {
		if arg == "--console" {
			requested = true
			continue
		}
		args = append(args, arg)
	}
	os.Args = args
	return requested
}
