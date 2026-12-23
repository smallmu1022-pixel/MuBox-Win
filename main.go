package main

import (
	"embed"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime/debug"
	"time"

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
	// A startup crash must never be silent: record it where the
	// log page reads from and show it, instead of the app simply
	// "not opening" with nothing to send back (Liu 2026-12-23).
	defer func() {
		if r := recover(); r != nil {
			msg := fmt.Sprintf("MuBox 启动崩溃: %v", r)
			if dir, err := os.UserConfigDir(); err == nil {
				p := filepath.Join(dir, "MuBox", "crash.log")
				_ = os.MkdirAll(filepath.Dir(p), 0o700)
				_ = os.WriteFile(p, []byte(msg+"\n\n"+string(debug.Stack())), 0o600)
			}
			winreg.ShowErrorBox(msg)
			os.Exit(1)
		}
	}()
	if winreg.IsElevatedConnectLaunch(os.Args[1:]) {
		// Elevation handover: the unelevated instance that
		// relaunched us still holds the single-instance mutex
		// while it quits (bounded by its 3s exit watchdog).
		// Wait for it instead of surfacing its window and
		// exiting, which would lose the TUN connect.
		acquired := false
		for i := 0; i < 50 && !acquired; i++ {
			acquired = winreg.AcquireSingleInstance()
			if !acquired {
				time.Sleep(200 * time.Millisecond)
			}
		}
		if !acquired {
			winreg.BringExistingToFront()
			return
		}
	} else if !winreg.AcquireSingleInstance() {
		// Another MuBox is already running (usually hidden in the
		// tray after an upgrade install): surface its window
		// instead of exiting silently.
		winreg.BringExistingToFront()
		return
	}
	// The installer taskkills MuBox.exe before overwriting, which
	// orphans the previous instance's WebView2 group in Task
	// Manager; it then survives even a clean exit of this instance
	// and reads as "退出不杀后台进程" (Liu 2026-12-23). We hold
	// the single-instance mutex and have not spawned WebView2 yet,
	// so any parentless WebView2 is a leftover: kill it now.
	// WebView2 belonging to still-running apps is never touched.
	winreg.KillOrphanedWebView()
	// Bind this process to a KILL_ON_JOB_CLOSE Job Object BEFORE
	// Wails spawns the WebView2 group, so the group is born inside
	// the job and the kernel kills it whenever MuBox dies — tray
	// quit, crash, or the installer's taskkill. Exit-time
	// descendant enumeration alone still left background processes
	// on Liu's device (2026-12-23, tray quit confirmed).
	winreg.BindKillOnCloseJob()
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
