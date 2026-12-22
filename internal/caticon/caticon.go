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
var DefaultSizes = []int{16, 20, 24, 32, 40, 48, 64, 128, 256}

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

// Draw renders the original cat at size x size pixels. Downscaling
// uses area averaging (box filter over the exact source rectangle,
// premultiplied alpha) instead of bilinear point sampling, which
// aliased badly at tray sizes and made the cat look blurry (Liu:
// 托盘猫图标过于模糊). The artwork is cropped to its alpha bbox so
// the face fills the icon, and small sizes get a contrast/saturation
// lift plus a thicker ring and bigger status dot so the face and
// the green dot stay readable at 16-32px. Connected: green ring +
// green dot bottom right. Disconnected: dimmed/desaturated cat +
// grey ring.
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
	// Crop to the non-transparent bbox (square, centred) so the face
	// is as large as possible in the tiny tray slot.
	minX, minY, maxX, maxY := sb.Max.X, sb.Max.Y, sb.Min.X, sb.Min.Y
	for y := sb.Min.Y; y < sb.Max.Y; y++ {
		for x := sb.Min.X; x < sb.Max.X; x++ {
			if _, _, _, a := src.At(x, y).RGBA(); a > 0x1000 {
				minX, minY = min(minX, x), min(minY, y)
				maxX, maxY = max(maxX, x+1), max(maxY, y+1)
			}
		}
	}
	if maxX <= minX || maxY <= minY {
		minX, minY, maxX, maxY = sb.Min.X, sb.Min.Y, sb.Max.X, sb.Max.Y
	}
	side := float64(max(maxX-minX, maxY-minY))
	cx := float64(minX+maxX) / 2
	cy := float64(minY+maxY) / 2
	originX, originY := cx-side/2, cy-side/2
	scale := side / float64(size) // source pixels per dest pixel
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			sx0 := originX + float64(x)*scale
			sy0 := originY + float64(y)*scale
			sx1, sy1 := sx0+scale, sy0+scale
			var pr, pg, pb, pa, wsum float64
			for sy := int(math.Floor(sy0)); sy < int(math.Ceil(sy1)); sy++ {
				wy := math.Min(sy1, float64(sy+1)) - math.Max(sy0, float64(sy))
				if wy <= 0 {
					continue
				}
				for sx := int(math.Floor(sx0)); sx < int(math.Ceil(sx1)); sx++ {
					wx := math.Min(sx1, float64(sx+1)) - math.Max(sx0, float64(sx))
					if wx <= 0 {
						continue
					}
					w := wx * wy
					wsum += w
					if sx < sb.Min.X || sx >= sb.Max.X || sy < sb.Min.Y || sy >= sb.Max.Y {
						continue
					}
					cr, cg, cb, ca := src.At(sx, sy).RGBA() // 16-bit premultiplied
					pr += float64(cr) / 257 * w
					pg += float64(cg) / 257 * w
					pb += float64(cb) / 257 * w
					pa += float64(ca) / 257 * w
				}
			}
			if wsum == 0 || pa == 0 {
				continue
			}
			a := pa / wsum
			// Un-premultiply for storage.
			c := color.RGBA{
				R: clamp255(pr / wsum * 255 / a),
				G: clamp255(pg / wsum * 255 / a),
				B: clamp255(pb / wsum * 255 / a),
				A: clamp255(a),
			}
			if size <= 32 {
				c = sharpenSmall(c)
			}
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
	// Status ring + dot over the original artwork. Ring/dot are
	// thicker at tray sizes so they survive 16px.
	ring := ringDisconnected
	if connected {
		ring = ringConnected
	}
	ringHalf := math.Max(0.045, 1.1/float64(size))
	dotR := math.Max(0.13, 2.6/float64(size))
	aa := 2.0 / float64(size)
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			px := (float64(x)+0.5)/float64(size)*2 - 1
			py := (float64(y)+0.5)/float64(size)*2 - 1
			c := img.RGBAAt(x, y)
			c = over(c, ring, coverage(annulus(px, py, 0.93, ringHalf), aa))
			if connected {
				c = over(c, white, coverage(circle(px, py, 0.62, 0.62, dotR+0.045), aa))
				c = over(c, ringConnected, coverage(circle(px, py, 0.62, 0.62, dotR), aa))
			}
			img.SetRGBA(x, y, c)
		}
	}
	return img
}

func clamp255(v float64) uint8 {
	if v < 0 {
		return 0
	}
	if v > 255 {
		return 255
	}
	return uint8(math.Round(v))
}

// sharpenSmall lifts contrast and saturation for tray sizes so the
// white cat's features stay distinguishable against the taskbar.
func sharpenSmall(c color.RGBA) color.RGBA {
	grey := 0.299*float64(c.R) + 0.587*float64(c.G) + 0.114*float64(c.B)
	adj := func(v uint8) uint8 {
		f := grey + (float64(v)-grey)*1.12 // saturation
		f = 128 + (f-128)*1.18             // contrast
		return clamp255(f)
	}
	c.R, c.G, c.B = adj(c.R), adj(c.G), adj(c.B)
	return c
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
