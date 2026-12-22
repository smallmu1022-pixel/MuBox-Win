// Package caticon renders the MuBox original cat image (the Android
// halo_cat / ic_launcher_foreground white cat, embedded as base64
// text in cat_png_b64.go because the push channel is text-only) for
// the tray and the exe icon, so every surface shows the same
// original artwork. Connected adds a green ring + dot; disconnected
// dims/desaturates the cat with a grey ring (Android BigToggle
// two-state treatment).
package caticon

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"sync"
)

// DefaultSizes are the ICO sizes Windows picks from (tray 16/24/32,
// Explorer 48/64/128/256).
var DefaultSizes = []int{16, 24, 32, 48, 64, 128, 256}

var (
	ringConnected    = color.RGBA{0x22, 0xC5, 0x5E, 0xFF} // green
	ringDisconnected = color.RGBA{0x9C, 0xA3, 0xAF, 0xFF} // grey
	white            = color.RGBA{0xFF, 0xFF, 0xFF, 0xFF}
)

var (
	catOnce  sync.Once
	catImage image.Image
)

// originalCat decodes the embedded MuBox original cat PNG once.
func originalCat() image.Image {
	catOnce.Do(func() {
		data, err := base64.StdEncoding.DecodeString(catPNGB64)
		if err != nil {
			return
		}
		img, err := png.Decode(bytes.NewReader(data))
		if err == nil {
			catImage = img
		}
	})
	return catImage
}

// Draw renders the original cat at size x size pixels, scaled with
// bilinear filtering. Connected: green ring + green dot bottom
// right. Disconnected: dimmed/desaturated cat + grey ring.
func Draw(size int, connected bool) *image.RGBA {
	if size < 1 {
		size = 1
	}
	img := image.NewRGBA(image.Rect(0, 0, size, size))
	src := originalCat()
	if src == nil {
		return img
	}
	sb := src.Bounds()
	sw, sh := sb.Dx(), sb.Dy()
	for y := 0; y < size; y++ {
		fy := (float64(y)+0.5)/float64(size)*float64(sh) - 0.5
		y0 := int(math.Floor(fy))
		ty := fy - float64(y0)
		for x := 0; x < size; x++ {
			fx := (float64(x)+0.5)/float64(size)*float64(sw) - 0.5
			x0 := int(math.Floor(fx))
			tx := fx - float64(x0)
			var r, g, b, a float64
			for _, d := range []struct {
				dx, dy int
				w      float64
			}{{0, 0, (1 - tx) * (1 - ty)}, {1, 0, tx * (1 - ty)}, {0, 1, (1 - tx) * ty}, {1, 1, tx * ty}} {
				sx := min(max(x0+d.dx, 0), sw-1)
				sy := min(max(y0+d.dy, 0), sh-1)
				cr, cg, cb, ca := src.At(sb.Min.X+sx, sb.Min.Y+sy).RGBA()
				r += float64(cr>>8) * d.w
				g += float64(cg>>8) * d.w
				b += float64(cb>>8) * d.w
				a += float64(ca>>8) * d.w
			}
			c := color.RGBA{uint8(math.Round(r)), uint8(math.Round(g)), uint8(math.Round(b)), uint8(math.Round(a))}
			if !connected && c.A > 0 {
				grey := 0.299*float64(c.R) + 0.587*float64(c.G) + 0.114*float64(c.B)
				mix := func(v uint8) uint8 {
					return uint8(math.Round((float64(v)*0.45 + grey*0.55) * 0.86))
				}
				c.R, c.G, c.B = mix(c.R), mix(c.G), mix(c.B)
			}
			img.SetRGBA(x, y, c)
		}
	}
	// Status ring + dot over the original artwork.
	ring := ringDisconnected
	if connected {
		ring = ringConnected
	}
	aa := 2.0 / float64(size)
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			px := (float64(x)+0.5)/float64(size)*2 - 1
			py := (float64(y)+0.5)/float64(size)*2 - 1
			c := img.RGBAAt(x, y)
			c = over(c, ring, coverage(annulus(px, py, 0.93, 0.045), aa))
			if connected {
				c = over(c, white, coverage(circle(px, py, 0.62, 0.62, 0.17), aa))
				c = over(c, ringConnected, coverage(circle(px, py, 0.62, 0.62, 0.13), aa))
			}
			img.SetRGBA(x, y, c)
		}
	}
	return img
}

// PNG renders the cat as PNG bytes at the given size.
func PNG(size int, connected bool) ([]byte, error) {
	if size < 1 || size > 4096 {
		return nil, fmt.Errorf("图标尺寸无效: %d", size)
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, Draw(size, connected)); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ICO renders a multi-size Windows .ico (PNG-compressed entries,
// supported since Vista) for the given sizes; empty sizes means
// DefaultSizes.
func ICO(connected bool, sizes []int) ([]byte, error) {
	if len(sizes) == 0 {
		sizes = DefaultSizes
	}
	images := make([][]byte, len(sizes))
	for i, size := range sizes {
		if size < 1 || size > 256 {
			return nil, fmt.Errorf("ICO 尺寸无效: %d（应为 1-256）", size)
		}
		data, err := PNG(size, connected)
		if err != nil {
			return nil, err
		}
		images[i] = data
	}
	var buf bytes.Buffer
	// ICONDIR: reserved, type=1 (icon), count.
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(len(sizes)))
	offset := 6 + 16*len(sizes)
	for i, size := range sizes {
		dim := byte(size)
		if size == 256 {
			dim = 0 // 0 means 256 in ICO entries
		}
		buf.WriteByte(dim)                                      // width
		buf.WriteByte(dim)                                      // height
		buf.WriteByte(0)                                        // palette colours
		buf.WriteByte(0)                                        // reserved
		_ = binary.Write(&buf, binary.LittleEndian, uint16(1))  // planes
		_ = binary.Write(&buf, binary.LittleEndian, uint16(32)) // bits per pixel
		_ = binary.Write(&buf, binary.LittleEndian, uint32(len(images[i])))
		_ = binary.Write(&buf, binary.LittleEndian, uint32(offset))
		offset += len(images[i])
	}
	for _, data := range images {
		buf.Write(data)
	}
	return buf.Bytes(), nil
}

// --- signed distance helpers (negative = inside) ---

func coverage(dist, aa float64) float64 {
	c := 0.5 - dist/aa
	if c < 0 {
		return 0
	}
	if c > 1 {
		return 1
	}
	return c
}

// over alpha-composites src (with coverage alpha) onto dst.
func over(dst, src color.RGBA, alpha float64) color.RGBA {
	if alpha <= 0 {
		return dst
	}
	if alpha > 1 {
		alpha = 1
	}
	da := float64(dst.A) / 255
	outA := alpha + da*(1-alpha)
	if outA == 0 {
		return color.RGBA{}
	}
	blend := func(s, d uint8) uint8 {
		v := (float64(s)*alpha + float64(d)*da*(1-alpha)) / outA
		return uint8(math.Round(v))
	}
	return color.RGBA{
		R: blend(src.R, dst.R),
		G: blend(src.G, dst.G),
		B: blend(src.B, dst.B),
		A: uint8(math.Round(outA * 255)),
	}
}

func circle(x, y, cx, cy, r float64) float64 {
	return math.Hypot(x-cx, y-cy) - r
}

func annulus(x, y, r, halfWidth float64) float64 {
	return math.Abs(math.Hypot(x, y)-r) - halfWidth
}
