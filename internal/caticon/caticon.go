// Package caticon draws the MuBox cat icon programmatically (round
// face, triangle ears, eyes, whiskers) so the tray and the exe share
// one source of truth with no binary asset to keep in sync. The ring
// around the cat is green when connected and grey when disconnected.
// Shapes are signed-distance fields evaluated per pixel, which gives
// clean anti-aliasing at every size from 16px tray to 1024px app icon.
package caticon

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
)

// DefaultSizes are the ICO sizes Windows picks from (tray 16/24/32,
// Explorer 48/64/128/256).
var DefaultSizes = []int{16, 24, 32, 48, 64, 128, 256}

var (
	ringConnected    = color.RGBA{0x22, 0xC5, 0x5E, 0xFF} // green
	ringDisconnected = color.RGBA{0x9C, 0xA3, 0xAF, 0xFF} // grey
	disc             = color.RGBA{0x1F, 0x29, 0x37, 0xFF} // dark slate
	face             = color.RGBA{0xF5, 0x9E, 0x0B, 0xFF} // orange
	faceDark         = color.RGBA{0xD9, 0x77, 0x06, 0xFF}
	muzzle           = color.RGBA{0xFF, 0xF7, 0xED, 0xFF} // cream
	pink             = color.RGBA{0xF9, 0xA8, 0xD4, 0xFF}
	ink              = color.RGBA{0x11, 0x18, 0x27, 0xFF}
	white            = color.RGBA{0xFF, 0xFF, 0xFF, 0xFF}
)

// Draw renders the cat at size x size pixels. Coordinates below are
// in a -1..1 space, y down.
func Draw(size int, connected bool) *image.RGBA {
	if size < 1 {
		size = 1
	}
	img := image.NewRGBA(image.Rect(0, 0, size, size))
	ring := ringDisconnected
	if connected {
		ring = ringConnected
	}
	// Anti-aliasing width in normalised units: about one pixel.
	aa := 2.0 / float64(size)
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			px := (float64(x)+0.5)/float64(size)*2 - 1
			py := (float64(y)+0.5)/float64(size)*2 - 1
			c := color.RGBA{}
			// Background disc + status ring.
			c = over(c, disc, coverage(circle(px, py, 0, 0, 0.94), aa))
			c = over(c, ring, coverage(annulus(px, py, 0.90, 0.085), aa))
			// Ears (behind the face).
			for _, s := range []float64{-1, 1} {
				c = over(c, faceDark, coverage(triangle(px, py,
					s*0.62, -0.10, s*0.42, -0.80, s*0.08, -0.40), aa))
				c = over(c, pink, coverage(triangle(px, py,
					s*0.50, -0.24, s*0.41, -0.62, s*0.20, -0.40), aa))
			}
			// Face + muzzle.
			c = over(c, face, coverage(ellipse(px, py, 0, 0.16, 0.64, 0.57), aa))
			c = over(c, muzzle, coverage(ellipse(px, py, 0, 0.38, 0.34, 0.24), aa))
			// Forehead stripes.
			for _, sx := range []float64{-0.22, 0, 0.22} {
				c = over(c, faceDark, coverage(segment(px, py, sx, -0.33, sx, -0.19, 0.032), aa))
			}
			// Eyes + highlights.
			for _, s := range []float64{-1, 1} {
				c = over(c, ink, coverage(ellipse(px, py, s*0.25, 0.02, 0.075, 0.11), aa))
				c = over(c, white, coverage(circle(px, py, s*0.25+0.03, -0.03, 0.03), aa))
			}
			// Nose + mouth.
			c = over(c, pink, coverage(ellipse(px, py, 0, 0.26, 0.09, 0.06), aa))
			c = over(c, ink, coverage(segment(px, py, 0, 0.32, 0, 0.40, 0.02), aa))
			c = over(c, ink, coverage(segment(px, py, 0, 0.40, -0.10, 0.46, 0.02), aa))
			c = over(c, ink, coverage(segment(px, py, 0, 0.40, 0.10, 0.46, 0.02), aa))
			// Whiskers.
			for _, s := range []float64{-1, 1} {
				c = over(c, white, coverage(segment(px, py, s*0.30, 0.28, s*0.77, 0.18, 0.02), aa))
				c = over(c, white, coverage(segment(px, py, s*0.30, 0.38, s*0.75, 0.42, 0.02), aa))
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

// ellipse is an approximation good enough for icon shapes.
func ellipse(x, y, cx, cy, rx, ry float64) float64 {
	dx, dy := (x-cx)/rx, (y-cy)/ry
	return (math.Hypot(dx, dy) - 1) * math.Min(rx, ry)
}

func segment(x, y, ax, ay, bx, by, halfWidth float64) float64 {
	px, py := x-ax, y-ay
	dx, dy := bx-ax, by-ay
	t := (px*dx + py*dy) / (dx*dx + dy*dy)
	if t < 0 {
		t = 0
	}
	if t > 1 {
		t = 1
	}
	return math.Hypot(px-dx*t, py-dy*t) - halfWidth
}

// triangle is the exact signed distance to a triangle.
func triangle(x, y, ax, ay, bx, by, cx, cy float64) float64 {
	d := math.Min(
		segmentDist(x, y, ax, ay, bx, by),
		math.Min(segmentDist(x, y, bx, by, cx, cy),
			segmentDist(x, y, cx, cy, ax, ay)))
	// Sign from barycentric half-plane tests.
	s1 := sign(x, y, ax, ay, bx, by)
	s2 := sign(x, y, bx, by, cx, cy)
	s3 := sign(x, y, cx, cy, ax, ay)
	inside := (s1 >= 0 && s2 >= 0 && s3 >= 0) || (s1 <= 0 && s2 <= 0 && s3 <= 0)
	if inside {
		return -d
	}
	return d
}

func segmentDist(x, y, ax, ay, bx, by float64) float64 {
	return segment(x, y, ax, ay, bx, by, 0)
}

func sign(x, y, ax, ay, bx, by float64) float64 {
	return (x-bx)*(ay-by) - (ax-bx)*(y-by)
}
