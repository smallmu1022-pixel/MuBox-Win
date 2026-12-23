package main

import (
	"embed"
	"log"
	"runtime/debug"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"

	"mubox-win/internal/winreg"
)

//go:embed all:frontend/dist
var assets embed.FS

func main() {
	// Memory (Liu screenshot: MuBox group 212 MB, main process 75.5 MB):
	// halve the Go heap growth headroom (default GOGC=100) so the
	// embedded core's idle heap is returned sooner. 50 is a moderate
	// setting: no hard memory limit, so heavy traffic can still grow
	// the heap instead of GC-thrashing against a cap.
	debug.SetGCPercent(50)
	if !winreg.AcquireSingleInstance() {
		return // another MuBox is already running (tray)
	}
	app := NewApp()
	err := wails.Run(&options.App{
		Title: "MuBox",
		Width: 800, Height: 600, MinWidth: 800, MinHeight: 600,
		MaxWidth: 800, MaxHeight: 600,
		DisableResize: true, // fixed 800x600 size, not drag-resizable (Liu)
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
			// Memory: the WebView2 GPU process alone was 54 MB in
			// Liu's task-manager screenshot. The UI is static glass
			// (no backdrop blur, only 250 ms transitions), so
			// software rasterization is enough and the GPU process
			// shrinks/disappears. This goes through the Wails API
			// (--disable-gpu switch), which WebView2 honors even
			// for elevated apps, unlike WEBVIEW2_* env vars that
			// Microsoft ignores when the host runs as admin.
			WebviewGpuIsDisabled: true,
			// Fixed 800x600 window: pinch zoom only wastes
			// renderer work/memory.
			DisablePinchZoom: true,
		},
	})
	if err != nil {
		log.Fatal(err)
	}
}
