# ADR 0010: Native executable and app bundle icons

## Status

Accepted

## Context

The application already uses `assets/logo.svg` in the interface and a PNG rendering for its tray icon. Native executable resources and packaged desktop apps need platform-specific icon formats.

## Decision

Use the tray PNG, which is rendered from the logo SVG, as the source for native icon assets. Generate a Windows ICO and architecture-specific Windows resource object files so Windows executables embed the icon. Keep a macOS ICNS asset at the path expected by Wails app-bundle packaging. Linux standalone ELF executables do not have a standard application icon field; Linux launchers and packages can reference the PNG asset.

Run `task icons` to regenerate the ICO, ICNS, and Windows resource files after updating the source PNG. The `build` task continues to produce the current standalone executable and benefits from the Windows resource files automatically.

## Consequences

- Windows amd64 and arm64 executables display the application icon.
- Wails macOS `.app` packaging can use `build/darwin/icons.icns`.
- Linux desktop packaging must point its launcher metadata to the PNG icon.
- Regeneration requires the Wails v3 CLI.
