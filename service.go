package main

import "context"

// UIService exposes the tunnel lifecycle to the Wails frontend.
// Keep methods here small; tunnel behavior belongs in App and TunnelProvider.
type UIService struct {
	app    *App
	logbuf *LogBuffer
}

func NewUIService(app *App, logbuf *LogBuffer) *UIService {
	return &UIService{app: app, logbuf: logbuf}
}

func (s *UIService) GetState() TunnelSnapshot {
	return s.app.Snapshot()
}

func (s *UIService) Connect(config TunnelConfig) TunnelSnapshot {
	return s.app.Start(context.Background(), config)
}

func (s *UIService) Disconnect() TunnelSnapshot {
	return s.app.Stop(context.Background())
}

func (s *UIService) GetLogs(afterID uint64) []LogEntry {
	return s.logbuf.Get(afterID)
}

func (s *UIService) ClearLogs() {
	s.logbuf.Clear()
}

func (s *UIService) GetLogSettings() LogSettings {
	return s.logbuf.Settings()
}

func (s *UIService) SetLogCapacity(capacity int) LogSettings {
	return s.logbuf.SetCapacity(capacity)
}
