//go:build windows

package tray

import (
	"fmt"
	"os"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"mubox-win/internal/caticon"
)

var (
	user32   = syscall.NewLazyDLL("user32.dll")
	shell32  = syscall.NewLazyDLL("shell32.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")

	procRegisterClassExW    = user32.NewProc("RegisterClassExW")
	procCreateWindowExW     = user32.NewProc("CreateWindowExW")
	procDefWindowProcW      = user32.NewProc("DefWindowProcW")
	procGetMessageW         = user32.NewProc("GetMessageW")
	procTranslateMessage    = user32.NewProc("TranslateMessage")
	procDispatchMessageW    = user32.NewProc("DispatchMessageW")
	procPostQuitMessage     = user32.NewProc("PostQuitMessage")
	procLoadImageW          = user32.NewProc("LoadImageW")
	procPostMessageW        = user32.NewProc("PostMessageW")
	procGetSystemMetrics    = user32.NewProc("GetSystemMetrics")
	procCreatePopupMenu     = user32.NewProc("CreatePopupMenu")
	procAppendMenuW         = user32.NewProc("AppendMenuW")
	procTrackPopupMenu      = user32.NewProc("TrackPopupMenu")
	procDestroyMenu         = user32.NewProc("DestroyMenu")
	procGetCursorPos        = user32.NewProc("GetCursorPos")
	procSetForegroundWindow = user32.NewProc("SetForegroundWindow")
	procShellNotifyIconW    = shell32.NewProc("Shell_NotifyIconW")
	procGetModuleHandleW    = kernel32.NewProc("GetModuleHandleW")
)

const (
	wmTrayCallback  = 0x8000 + 1 // WM_APP+1
	wmTraySetIcon   = 0x8000 + 2 // WM_APP+2: apply SetConnected state
	wmTrayNotify    = 0x8000 + 3 // WM_APP+3: show pending balloon
	ninBalloonClick = 0x0405     // NIN_BALLOONUSERCLICK
	nifInfo         = 0x00000010
	niifInfo        = 0x00000001
	wmLButtonDblClk = 0x0203
	wmRButtonUp     = 0x0205
	nimAdd          = 0x00000000
	nimModify       = 0x00000001
	nimDelete       = 0x00000002
	nifMessage      = 0x00000001
	nifIcon         = 0x00000002
	nifTip          = 0x00000004
	mfString        = 0x00000000
	mfPopup         = 0x00000010
	mfChecked       = 0x00000008
	mfSeparator     = 0x00000800
	tpmReturnCmd    = 0x00000100
	tpmRightButton  = 0x00000002
	imageIcon       = 1 // IMAGE_ICON
	lrLoadFromFile  = 0x00000010
	smCxSmIcon      = 49
	smCySmIcon      = 50
)

type wndClassEx struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     uintptr
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       uintptr
}

type notifyIconData struct {
	cbSize           uint32
	hWnd             uintptr
	uID              uint32
	uFlags           uint32
	uCallbackMessage uint32
	hIcon            uintptr
	szTip            [128]uint16
	dwState          uint32
	dwStateMask      uint32
	szInfo           [256]uint16
	uTimeoutVersion  uint32
	szInfoTitle      [64]uint16
	dwInfoFlags      uint32
	guidItem         [16]byte
	hBalloonIcon     uintptr
}

type point struct{ x, y int32 }

type msg struct {
	hWnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      point
}

var activeCallbacks Callbacks

// trayMu guards trayHwnd and the cached cat HICONs. SetConnected may
// be called from any goroutine; the actual Shell_NotifyIcon update
// happens on the tray message loop via wmTraySetIcon.
var trayMu sync.Mutex
var trayHwnd uintptr
var pendingBalloonTitle, pendingBalloonBody string
var catIcons = map[bool]uintptr{}

// notifyConnected marshals a SetConnected call onto the tray window.
// Before Run creates the window it is a no-op: Run reads Connected()
// for the initial icon.
func notifyConnected() {
	trayMu.Lock()
	hwnd := trayHwnd
	trayMu.Unlock()
	if hwnd != 0 {
		procPostMessageW.Call(hwnd, wmTraySetIcon, 0, 0)
	}
}

// RemoveIcon deletes the tray icon immediately on the real-exit
// path, instead of leaving a ghost cat in the tray until the shell
// notices the process died and the user hovers over it.
func RemoveIcon() {
	trayMu.Lock()
	hwnd := trayHwnd
	trayMu.Unlock()
	if hwnd == 0 {
		return
	}
	nid := notifyIconData{
		cbSize: uint32(unsafe.Sizeof(notifyIconData{})),
		hWnd:   hwnd,
		uID:    1,
	}
	procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
}

// catIcon returns the cached HICON for the state, creating it from
// the programmatic cat ICO on first use. The ICO is written to a
// temp file for LoadImage (LR_LOADFROMFILE picks the best of the
// embedded sizes for the tray) and removed right after loading; the
// HICON itself is cached for the process lifetime (two icons max).
// There is deliberately no IDI_APPLICATION fallback: a generic icon
// would silently hide a broken cat.
func catIcon(connected bool) (uintptr, error) {
	trayMu.Lock()
	defer trayMu.Unlock()
	if icon, ok := catIcons[connected]; ok && icon != 0 {
		return icon, nil
	}
	data, err := caticon.ICO(connected, caticon.TraySizes)
	if err != nil {
		return 0, err
	}
	tmp, err := os.CreateTemp("", "mubox-tray-*.ico")
	if err != nil {
		return 0, fmt.Errorf("托盘图标临时文件创建失败: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return 0, fmt.Errorf("托盘图标写入失败: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return 0, fmt.Errorf("托盘图标写入失败: %w", err)
	}
	cx, _, _ := procGetSystemMetrics.Call(smCxSmIcon)
	cy, _, _ := procGetSystemMetrics.Call(smCySmIcon)
	if cx == 0 {
		cx = 16
	}
	if cy == 0 {
		cy = 16
	}
	// Load at 2x the tray slot (clamped 32-64, all exact entries in
	// TraySizes): the shell downscales to the slot, which stays
	// sharp on high-DPI taskbars instead of upscaling a 16px bitmap
	// (the blurry tray cat Liu reported).
	cx = min(max(cx*2, 32), 64)
	cy = min(max(cy*2, 32), 64)
	icon, _, callErr := procLoadImageW.Call(0,
		uintptr(unsafe.Pointer(utf16(tmpName))),
		imageIcon, cx, cy, lrLoadFromFile)
	if icon == 0 {
		return 0, fmt.Errorf("托盘猫图标加载失败: %v", callErr)
	}
	catIcons[connected] = icon
	return icon, nil
}

// trayTip is the hover text for the current state.
func trayTip(connected bool) string {
	if connected {
		return "MuBox · 已连接"
	}
	return "MuBox · 未连接"
}

// applyIcon swaps the tray icon/tooltip to the current Connected()
// state. Runs on the tray message loop only.
func applyIcon(hwnd uintptr) {
	connected := Connected()
	icon, err := catIcon(connected)
	if err != nil || icon == 0 {
		return // keep the previous icon rather than a generic one
	}
	nid := notifyIconData{
		cbSize: uint32(unsafe.Sizeof(notifyIconData{})),
		hWnd:   hwnd,
		uID:    1,
		uFlags: nifIcon | nifTip,
		hIcon:  icon,
	}
	tip, _ := syscall.UTF16FromString(trayTip(connected))
	copy(nid.szTip[:], tip)
	procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
}

func utf16(s string) *uint16 {
	p, _ := syscall.UTF16PtrFromString(s)
	return p
}

func wndProc(hwnd uintptr, message uint32, wParam, lParam uintptr) uintptr {
	if message == wmTraySetIcon {
		applyIcon(hwnd)
		return 0
	}
	if message == wmTrayNotify {
		showBalloon(hwnd)
		return 0
	}
	if message == wmTrayCallback {
		switch uint32(lParam) {
		case ninBalloonClick:
			if activeCallbacks.OnBalloonClick != nil {
				activeCallbacks.OnBalloonClick()
			} else if activeCallbacks.OnDoubleClick != nil {
				activeCallbacks.OnDoubleClick()
			}
		case wmLButtonDblClk:
			if activeCallbacks.OnDoubleClick != nil {
				activeCallbacks.OnDoubleClick()
			}
		case wmRButtonUp:
			showMenu(hwnd)
		}
		return 0
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(message), wParam, lParam)
	return r
}

func appendItems(menu uintptr, items []MenuItem) {
	for _, it := range items {
		if it.Label == "-" {
			procAppendMenuW.Call(menu, mfSeparator, 0, 0)
			continue
		}
		flags := uintptr(mfString)
		if it.Checked {
			flags |= mfChecked
		}
		if len(it.Sub) > 0 {
			sub, _, _ := procCreatePopupMenu.Call()
			appendItems(sub, it.Sub)
			procAppendMenuW.Call(menu, flags|mfPopup, sub, uintptr(unsafe.Pointer(utf16(it.Label))))
		} else {
			procAppendMenuW.Call(menu, flags, uintptr(it.ID), uintptr(unsafe.Pointer(utf16(it.Label))))
		}
	}
}

func showMenu(hwnd uintptr) {
	if activeCallbacks.Menu == nil {
		return
	}
	menu, _, _ := procCreatePopupMenu.Call()
	if menu == 0 {
		return
	}
	defer procDestroyMenu.Call(menu)
	appendItems(menu, activeCallbacks.Menu())
	var pt point
	procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	procSetForegroundWindow.Call(hwnd)
	cmd, _, _ := procTrackPopupMenu.Call(menu, tpmReturnCmd|tpmRightButton,
		uintptr(pt.x), uintptr(pt.y), 0, hwnd, 0)
	if cmd != 0 && activeCallbacks.OnSelect != nil {
		activeCallbacks.OnSelect(int(cmd))
	}
}

// Run creates the tray icon and blocks in the message loop. Call it in
// its own goroutine; it locks itself to an OS thread as Win32 requires.
func Run(cb Callbacks) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	activeCallbacks = cb

	hInstance, _, _ := procGetModuleHandleW.Call(0)
	className := utf16("MuBoxTrayWindow")
	wc := wndClassEx{
		cbSize:        uint32(unsafe.Sizeof(wndClassEx{})),
		lpfnWndProc:   syscall.NewCallback(wndProc),
		hInstance:     hInstance,
		lpszClassName: className,
	}
	if r, _, err := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		return fmt.Errorf("托盘窗口类注册失败: %v", err)
	}
	hwnd, _, err := procCreateWindowExW.Call(0, uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(utf16("MuBox"))), 0, 0, 0, 0, 0, 0, 0, hInstance, 0)
	if hwnd == 0 {
		return fmt.Errorf("托盘窗口创建失败: %v", err)
	}
	trayMu.Lock()
	trayHwnd = hwnd
	trayMu.Unlock()
	defer func() {
		trayMu.Lock()
		trayHwnd = 0
		trayMu.Unlock()
	}()
	icon, err := catIcon(Connected())
	if err != nil {
		return err
	}
	nid := notifyIconData{
		cbSize:           uint32(unsafe.Sizeof(notifyIconData{})),
		hWnd:             hwnd,
		uID:              1,
		uFlags:           nifMessage | nifIcon | nifTip,
		uCallbackMessage: wmTrayCallback,
		hIcon:            icon,
	}
	tip, _ := syscall.UTF16FromString(trayTip(Connected()))
	copy(nid.szTip[:], tip)
	if r, _, err := procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&nid))); r == 0 {
		return fmt.Errorf("托盘图标添加失败: %v", err)
	}
	defer procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))

	var m msg
	for {
		r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
	return nil
}

// notifyBalloon queues a balloon for the tray message loop.
// Before Run creates the window it is dropped (patrol only runs
// while connected, long after startup).
func notifyBalloon(title, body string) {
	trayMu.Lock()
	pendingBalloonTitle, pendingBalloonBody = title, body
	hwnd := trayHwnd
	trayMu.Unlock()
	if hwnd != 0 {
		procPostMessageW.Call(hwnd, wmTrayNotify, 0, 0)
	}
}

// showBalloon displays the queued balloon via NIM_MODIFY+NIF_INFO.
// Runs on the tray message loop only.
func showBalloon(hwnd uintptr) {
	trayMu.Lock()
	title, body := pendingBalloonTitle, pendingBalloonBody
	pendingBalloonTitle, pendingBalloonBody = "", ""
	trayMu.Unlock()
	if title == "" && body == "" {
		return
	}
	nid := notifyIconData{
		cbSize:      uint32(unsafe.Sizeof(notifyIconData{})),
		hWnd:        hwnd,
		uID:         1,
		uFlags:      nifInfo,
		dwInfoFlags: niifInfo,
	}
	if t, err := syscall.UTF16FromString(title); err == nil {
		copy(nid.szInfoTitle[:], t)
	}
	if b, err := syscall.UTF16FromString(body); err == nil {
		copy(nid.szInfo[:], b)
	}
	procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
}
