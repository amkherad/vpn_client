package main

import (
	"embed"
	"io/fs"
	"log/slog"
	"os"

	"github.com/wailsapp/wails/v3/pkg/application"
)

//go:embed web
var webFiles embed.FS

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

	assets, err := fs.Sub(webFiles, "web")
	if err != nil {
		logger.Error("could not load embedded interface", "error", err)
		os.Exit(1)
	}

	service := NewUIService(NewApp(NewUnavailableTunnelProvider(), logger.With("component", "tunnel")), logBuffer, logger.With("component", "ui"))
	app := application.New(application.Options{
		Name:        "VPN Client",
		Description: "Cross-platform VPN client",
		Services: []application.Service{
			application.NewService(service),
		},
		Assets: application.AssetOptions{
			Handler: application.AssetFileServerFS(assets),
		},
		Mac: application.MacOptions{
			ApplicationShouldTerminateAfterLastWindowClosed: true,
		},
	})

	app.Window.NewWithOptions(application.WebviewWindowOptions{
		Title:            "VPN Client",
		Width:            1080,
		Height:           800,
		MinWidth:         360,
		MinHeight:        600,
		BackgroundColour: application.NewRGB(245, 248, 246),
		URL:              "/",
	})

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
