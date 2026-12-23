package caticon

import (
	"bytes"
	"encoding/binary"
	"image/png"
	"os"
	"path/filepath"
	"testing"
)

func TestPNGMagicAndSize(t *testing.T) {
	data, err := PNG(64, true)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(data, []byte{0x89, 'P', 'N', 'G'}) {
		t.Fatal("missing PNG magic")
	}
	cfg, err := png.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Width != 64 || cfg.Height != 64 {
		t.Fatalf("size = %dx%d", cfg.Width, cfg.Height)
	}
	if _, err := PNG(0, true); err == nil {
		t.Fatal("size 0 must error")
	}
}

func TestICOMagicAndEntries(t *testing.T) {
	data, err := ICO(true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) < 6 || data[0] != 0 || data[1] != 0 || data[2] != 1 || data[3] != 0 {
		t.Fatalf("bad ICONDIR header: % x", data[:6])
	}
	count := int(binary.LittleEndian.Uint16(data[4:6]))
	if count != len(DefaultSizes) {
		t.Fatalf("count = %d, want %d", count, len(DefaultSizes))
	}
	for i, size := range DefaultSizes {
		entry := data[6+i*16 : 6+(i+1)*16]
		wantDim := byte(size)
		if size == 256 {
			wantDim = 0
		}
		if entry[0] != wantDim || entry[1] != wantDim {
			t.Fatalf("entry %d dim = %d/%d, want %d", i, entry[0], entry[1], wantDim)
		}
		length := int(binary.LittleEndian.Uint32(entry[8:12]))
		offset := int(binary.LittleEndian.Uint32(entry[12:16]))
		if offset+length > len(data) {
			t.Fatalf("entry %d out of range", i)
		}
		if !bytes.HasPrefix(data[offset:], []byte{0x89, 'P', 'N', 'G'}) {
			t.Fatalf("entry %d is not PNG data", i)
		}
	}
	if _, err := ICO(true, []int{512}); err == nil {
		t.Fatal("ICO size 512 must error")
	}
}

func TestConnectedRingDiffers(t *testing.T) {
	on := Draw(128, true)
	off := Draw(128, false)
	// Top-centre pixel sits on the ring: green vs grey.
	onPx := on.RGBAAt(64, 6)
	offPx := off.RGBAAt(64, 6)
	if onPx == offPx {
		t.Fatalf("ring colour must differ by state, both %v", onPx)
	}
	if !(onPx.G > onPx.R && onPx.G > onPx.B) {
		t.Fatalf("connected ring should be green-dominant: %v", onPx)
	}
	diff := int(offPx.R) - int(offPx.G)
	if diff < -16 || diff > 16 {
		t.Fatalf("disconnected ring should be grey: %v", offPx)
	}
	// Face centre is the cat (orange/cream), not transparent.
	centre := on.RGBAAt(64, 80)
	if centre.A == 0 {
		t.Fatal("face centre must be opaque")
	}
	// Corners stay transparent.
	if corner := on.RGBAAt(0, 0); corner.A != 0 {
		t.Fatalf("corner must be transparent: %v", corner)
	}
	onPNG, _ := PNG(32, true)
	offPNG, _ := PNG(32, false)
	if bytes.Equal(onPNG, offPNG) {
		t.Fatal("connected/disconnected PNGs must differ")
	}
}

// TestGenerateBuildIcons materialises build/appicon.png and
// build/windows/icon.ico from the drawn cat. The repository push
// channel is text-only, so CI's `go test ./internal/...` step (which
// runs before `wails build`) regenerates the binary icons in the CI
// working tree; wails then embeds the cat into MuBox.exe (desktop /
// taskbar / start menu) and the NSIS installer picks up icon.ico.
func TestGenerateBuildIcons(t *testing.T) {
	pngData, err := AppPNG(1024)
	if err != nil {
		t.Fatal(err)
	}
	icoData, err := AppICO(nil)
	if err != nil {
		t.Fatal(err)
	}
	for path, data := range map[string][]byte{
		"../../build/appicon.png":      pngData,
		"../../build/windows/icon.ico": icoData,
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// TestSmallIconContrast locks the tray-size treatment: at 24px the
// disc behind the white cat must be deep blue (connected) or slate
// (disconnected), not the pale wash that made the tray icon
// unreadable, the cat centre stays white, and corners are clipped.
func TestSmallIconContrast(t *testing.T) {
	on := Draw(24, true)
	// Left-middle sits on the disc, inside the ring.
	disc := on.RGBAAt(3, 12)
	if !(int(disc.B) > int(disc.R)+40 && disc.R < 130) {
		t.Fatalf("connected disc should be deep blue: %v", disc)
	}
	off := Draw(24, false)
	slate := off.RGBAAt(3, 12)
	if mean := (int(slate.R) + int(slate.G) + int(slate.B)) / 3; mean > 150 {
		t.Fatalf("disconnected disc should be slate, mean %d: %v", mean, slate)
	}
	centre := on.RGBAAt(12, 13)
	if centre.R < 200 || centre.G < 200 || centre.B < 200 {
		t.Fatalf("cat centre should stay white: %v", centre)
	}
	if corner := on.RGBAAt(0, 0); corner.A != 0 {
		t.Fatalf("small icon corner must be clipped transparent: %v", corner)
	}
	// Every tray scaling step has an exact-size entry.
	for _, want := range []int{16, 20, 24, 28, 32, 36, 40, 44, 48} {
		found := false
		for _, s := range TraySizes {
			if s == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("TraySizes missing %d: %v", want, TraySizes)
		}
	}
}

// TestOriginalCatEmbedded proves the icon is the MuBox original
// artwork (432x432 launcher cat), not a redrawn substitute: the
// embedded PNG decodes at original size and the rendered centre is
// the white cat body.
func TestOriginalCatEmbedded(t *testing.T) {
	src := originalCat()
	if src == nil {
		t.Fatal("embedded original cat failed to decode")
	}
	if b := src.Bounds(); b.Dx() != 432 || b.Dy() != 432 {
		t.Fatalf("original cat size = %dx%d, want 432x432", b.Dx(), b.Dy())
	}
	img := Draw(256, true)
	centre := img.RGBAAt(128, 150)
	if centre.A == 0 || centre.R < 200 || centre.G < 200 || centre.B < 200 {
		t.Fatalf("centre should be white cat body: %v", centre)
	}
}

// TestDesktopIconContrast locks the desktop/exe icon treatment
// (Liu: 桌面图标显示问题): the 64/96/128 entries Explorer picks
// for scaled desktop icons must be the saturated-blue disc, not
// the pale white-on-pale artwork; no green status ring/dot; the
// scaled-desktop sizes 56/72/80/96 are embedded so Windows does
// not bitmap-scale a neighbour.
func TestDesktopIconContrast(t *testing.T) {
	for _, size := range []int{32, 48, 64, 96, 128} {
		img := DrawApp(size)
		// Top-centre sits on the disc above the cat's ears.
		disc := img.RGBAAt(size/2, size/16)
		if disc.A == 0 || !(int(disc.B) > int(disc.R)+40 && disc.R < 140) {
			t.Fatalf("size %d disc should be saturated blue: %v", size, disc)
		}
		// No green status ring: topmost centre pixel must not be
		// green-dominant like the tray connected ring.
		top := img.RGBAAt(size/2, 1)
		if int(top.G) > int(top.R)+30 && int(top.G) > int(top.B)+30 {
			t.Fatalf("size %d desktop icon must not carry the green ring: %v", size, top)
		}
		// Corners clipped transparent (no wifi-arc remnants).
		if corner := img.RGBAAt(0, 0); corner.A != 0 {
			t.Fatalf("size %d corner must be transparent: %v", size, corner)
		}
		if corner := img.RGBAAt(size-1, 0); corner.A != 0 {
			t.Fatalf("size %d top-right corner must be transparent (arcs clipped): %v", size, corner)
		}
		// Cat centre stays white.
		centre := img.RGBAAt(size/2, size*58/100)
		if centre.R < 190 || centre.G < 190 || centre.B < 190 {
			t.Fatalf("size %d cat centre should stay white: %v", size, centre)
		}
	}
	for _, want := range []int{32, 48, 56, 64, 72, 80, 96, 128, 256} {
		found := false
		for _, s := range DefaultSizes {
			if s == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("DefaultSizes missing desktop size %d: %v", want, DefaultSizes)
		}
	}
	data, err := AppICO(nil)
	if err != nil {
		t.Fatal(err)
	}
	if count := int(binary.LittleEndian.Uint16(data[4:6])); count != len(DefaultSizes) {
		t.Fatalf("AppICO count = %d, want %d", count, len(DefaultSizes))
	}
}
