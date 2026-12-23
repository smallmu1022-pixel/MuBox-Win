package main

import (
	"embed"
	"log"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"

	"mubox-win/internal/winreg"
)

//go:embed all:frontend/dist
var assets embed.FS

func main() {
	if !winreg.AcquireSingleInstance() {
		return // another MuBox is already running (tray)
	}
	app := NewApp()
	err := wails.Run(&options.App{
		Title: "MuBox",
		Width: 1100, Height: 760, MinWidth: 1100, MinHeight: 760,
		MaxWidth: 1100, MaxHeight: 760,
		DisableResize: true, // fixed standard size, not drag-resizable (Liu)
		Frameless:     true, // self-drawn titlebar + 20px rounded shell (Win10/11 alike)
		AssetServer: &assetserver.Options{
			Assets: assets,
		},
		BackgroundColour: &options.RGBA{R: 0, G: 0, B: 0, A: 0},
		OnStartup:        app.startup,
		OnShutdown:       app.shutdown,
		OnBeforeClose:    app.beforeClose,
		Bind:             []interface{}{app},
		Windows: &windows.Options{
			// Transparent webview so the CSS 20px rounded shell corners
			// show the desktop through them on Win10 and Win11 alike;
			// no square acrylic backdrop behind the rounded corners.
			WebviewIsTransparent: true,
			WindowIsTranslucent:  false,
		},
	})
	if err != nil {
		log.Fatal(err)
	}
}
