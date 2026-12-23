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

// DefaultSizes are the ICO sizes Windows picks from for the exe /
// desktop / taskbar icon. Explorer desktop slots are 32/48/96/256
// at 100% scaling and grow with DPI (48px medium becomes 60/72/96
// at 125%/150%/200%), so every common step is embedded: an
// exact-size entry is picked instead of bitmap-scaling a neighbour,
// which is what made the desktop cat look blurry (Liu: 桌面图标
// 显示问题). 56/72/80/96 were missing, so scaled desktops fell
// back to scaling the pale 64/128 entries.
var DefaultSizes = []int{16, 20, 24, 28, 32, 36, 40, 44, 48, 56, 64, 72, 80, 96, 128, 256}

// TraySizes are the sizes embedded in the tray ICO: every tray step
// plus 56/64 so the shell can downscale from 2x the slot size.
var TraySizes = []int{16, 20, 24, 28, 32, 36, 40, 44, 48, 56, 64}

var (
	ringConnected    = color.RGBA{0x16, 0xA3, 0x4A, 0xFF} // deep green, readable on light taskbars
	ringDisconnected = color.RGBA{0x6B, 0x72, 0x80, 0xFF} // slate grey (was pale grey, washed out)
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
// 托盘图标还是模糊的很，压根看不清楚).
//
// Small sizes (<=48, the tray/Explorer-small range) get a dedicated
// treatment because the artwork itself is low-contrast at 16-24px:
// a white cat on a pale-blue disc with a soft glow edge and wifi
// arcs in the corner. The crop is tightened to the disc (arcs and
// glow excluded, face bigger), the pale disc is deepened to a
// saturated blue (slate when disconnected) so the white cat pops,
// alpha is hardened to kill the glow fringe, and an unsharp mask
// restores the outline. Connected: green ring + green dot bottom
// right. Disconnected: slate disc + grey ring, cat kept bright.
func Draw(size int, connected bool) *image.RGBA {
	return draw(size, connected, false)
}

// DrawApp renders the static exe/desktop/taskbar icon. Unlike the
// tray icon it carries no connected-state ring or dot (a desktop
// shortcut cannot show live state, and the ring/dot only ate space
// and cluttered the cat at 32-96px). Every size gets the tight
// disc crop and the saturated-blue disc, not just <=48: desktop
// medium icons at 125%-200% scaling pick the 64/72/96 entries,
// which used to be the pale white-on-pale-blue artwork with stray
// wifi arcs outside the ring, so the shortcut cat washed out
// (Liu: 桌面图标还是看不清). The face sits upper-centre, clear of
// the shortcut-arrow overlay in the bottom-left corner.
func DrawApp(size int) *image.RGBA {
	return draw(size, true, true)
}

func draw(size int, connected, app bool) *image.RGBA {
	if size < 1 {
		size = 1
	}
	// App icons always use the tight/high-contrast treatment;
	// status (tray) icons only at tray sizes.
	small := app || size <= 48
	img := image.NewRGBA(image.Rect(0, 0, size, size))
	src := originalCat()
	if src == nil {
		return img
	}
	sb := src.Bounds()
	var side, cx, cy float64
	if small {
		// Tight crop on the disc: centre/side as fractions of the
		// 432px artwork (205,230 / 344), excluding the wifi arcs
		// (top right) and most of the glow.
		w := float64(sb.Dx())
		side = w * 344.0 / 432.0
		cx = float64(sb.Min.X) + w*205.0/432.0
		cy = float64(sb.Min.Y) + float64(sb.Dy())*230.0/432.0
	} else {
		// Crop to the non-transparent bbox (square, centred).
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
		side = float64(max(maxX-minX, maxY-minY))
		cx = float64(minX+maxX) / 2
		cy = float64(minY+maxY) / 2
	}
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
			if small {
				if app && size > 128 {
					c = appContrastLarge(c)
				} else {
					c = smallContrast(c, connected)
				}
			}
			if !connected && !app && c.A > 0 {
				grey := 0.299*float64(c.R) + 0.587*float64(c.G) + 0.114*float64(c.B)
				// Small sizes: gentle desaturation only. The old
				// heavy dim turned the disconnected tray icon into
				// an unreadable grey blob on a light taskbar.
				keep, dim := 0.45, 0.86
				if small {
					keep, dim = 0.72, 0.94
				}
				mix := func(v uint8) uint8 {
					return clamp255((float64(v)*keep + grey*(1-keep)) * dim)
				}
				c.R, c.G, c.B = mix(c.R), mix(c.G), mix(c.B)
			}
			img.SetRGBA(x, y, c)
		}
	}
	if small {
		// Full unsharp at tray/desktop-small sizes, gentler at
		// desktop-large sizes where area averaging softens less.
		amount := 0.85
		if size > 48 {
			amount = 0.5
		}
		if size > 128 {
			amount = 0.3
		}
		unsharp(img, amount)
	}
	if app {
		// Static desktop icon: clip glow/arc remnants outside the
		// disc, but no status ring/dot. The clip radius is 0.955,
		// not 1.0: without the tray ring covering it, the artwork's
		// chromatic glow fringe at the disc rim showed as coloured
		// speckles on the desktop. Alpha fades over the outer 3%
		// so the rim stays anti-aliased instead of jagged.
		disc := img.RGBAAt(size/2, size/16)
		for y := 0; y < size; y++ {
			for x := 0; x < size; x++ {
				px := (float64(x)+0.5)/float64(size)*2 - 1
				py := (float64(y)+0.5)/float64(size)*2 - 1
				r := math.Hypot(px, py)
				if r > 0.955 {
					img.SetRGBA(x, y, color.RGBA{})
					continue
				}
				if r <= 0.88 {
					continue
				}
				c := img.RGBAAt(x, y)
				// Rim band: repaint glow-fringe pixels (greenish
				// halo at the artwork's bottom/left rim) with the
				// disc colour, preserving the white cat and its
				// dark outline where they reach the rim.
				whiteCat := c.R > 200 && c.G > 200 && c.B > 200
				darkOutline := c.R < 90 && c.G < 90 && c.B < 90
				if !whiteCat && !darkOutline {
					c.R, c.G, c.B = disc.R, disc.G, disc.B
				}
				if r > 0.925 {
					c.A = clamp255(float64(c.A) * (0.955 - r) / 0.03)
				}
				img.SetRGBA(x, y, c)
			}
		}
		return img
	}
	// Status ring + dot over the original artwork. Ring/dot are
	// thicker at tray sizes so they survive 16px.
	ring := ringDisconnected
	if connected {
		ring = ringConnected
	}
	ringHalf := math.Max(0.045, 1.1/float64(size))
	dotR := math.Max(0.13, 2.6/float64(size))
	if small {
		// Thicker ring (~1.5px at 16, ~2.4px at 48) and a dot that
		// stays visible without swallowing the cat.
		ringHalf = math.Max(0.05, 1.5/float64(size))
		dotR = math.Max(0.11, 2.2/float64(size))
	}
	aa := 2.0 / float64(size)
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			px := (float64(x)+0.5)/float64(size)*2 - 1
			py := (float64(y)+0.5)/float64(size)*2 - 1
			if small && math.Hypot(px, py) > 1.0 {
				// Clip glow/arc remnants outside the disc.
				img.SetRGBA(x, y, color.RGBA{})
				continue
			}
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

// smallContrast makes the artwork readable at tray sizes: alpha is
// hardened (soft glow fringe removed) and the pale-blue disc behind
// the white cat is deepened to a saturated blue when connected, or
// slate when disconnected. Disc pixels are told apart from the cat
// by their blue tint (B well above R); the cat body is near-neutral
// white and keeps a contrast/saturation lift instead.
func smallContrast(c color.RGBA, connected bool) color.RGBA {
	if c.A > 0 {
		c.A = clamp255((float64(c.A) - 28) * 255 / 200)
	}
	if int(c.B) > int(c.R)+14 && int(c.G) > int(c.R)+5 && c.R > 110 {
		if connected {
			c.R = clamp255(float64(c.R) * 0.30)
			c.G = clamp255(float64(c.G) * 0.60)
			c.B = clamp255(float64(c.B) * 0.96)
		} else {
			c.R = clamp255(float64(c.R) * 0.42)
			c.G = clamp255(float64(c.G) * 0.48)
			c.B = clamp255(float64(c.B) * 0.58)
		}
		return c
	}
	grey := 0.299*float64(c.R) + 0.587*float64(c.G) + 0.114*float64(c.B)
	adj := func(v uint8) uint8 {
		f := grey + (float64(v)-grey)*1.12 // saturation
		f = 128 + (f-128)*1.18             // contrast
		return clamp255(f)
	}
	c.R, c.G, c.B = adj(c.R), adj(c.G), adj(c.B)
	return c
}

// appContrastLarge is the gentler disc deepening for desktop-large
// sizes (>128, Explorer large/extra-large and appicon.png): the
// pale disc still goes clearly blue so the white cat reads on a
// light desktop, but without the full small-size saturation or
// alpha hardening, which look harsh at 256px.
func appContrastLarge(c color.RGBA) color.RGBA {
	if int(c.B) > int(c.R)+14 && int(c.G) > int(c.R)+5 && c.R > 110 {
		c.R = clamp255(float64(c.R) * 0.45)
		c.G = clamp255(float64(c.G) * 0.70)
		c.B = clamp255(float64(c.B) * 0.98)
		return c
	}
	grey := 0.299*float64(c.R) + 0.587*float64(c.G) + 0.114*float64(c.B)
	adj := func(v uint8) uint8 {
		f := grey + (float64(v)-grey)*1.08
		f = 128 + (f-128)*1.10
		return clamp255(f)
	}
	c.R, c.G, c.B = adj(c.R), adj(c.G), adj(c.B)
	return c
}

// unsharp applies an unsharp mask (out = c + amount*(c - blur3x3))
// to the colour channels of opaque pixels, restoring the cat
// outline that area-averaging softens at 16-48px.
func unsharp(img *image.RGBA, amount float64) {
	b := img.Bounds()
	src := image.NewRGBA(b)
	copy(src.Pix, img.Pix)
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			c := src.RGBAAt(x, y)
			if c.A < 160 {
				// Semi-transparent rim pixels carry fringe colours;
				// sharpening them speckles the edge.
				continue
			}
			var sr, sg, sb, n float64
			for dy := -1; dy <= 1; dy++ {
				for dx := -1; dx <= 1; dx++ {
					nx, ny := x+dx, y+dy
					if nx < b.Min.X || nx >= b.Max.X || ny < b.Min.Y || ny >= b.Max.Y {
						continue
					}
					p := src.RGBAAt(nx, ny)
					w := 1.0
					if dx == 0 || dy == 0 {
						w = 2
					}
					if dx == 0 && dy == 0 {
						w = 4
					}
					// Weight by alpha so transparent neighbours do
					// not darken the rim.
					w *= float64(p.A) / 255
					sr += float64(p.R) * w
					sg += float64(p.G) * w
					sb += float64(p.B) * w
					n += w
				}
			}
			if n == 0 {
				continue
			}
			c.R = clamp255(float64(c.R) + amount*(float64(c.R)-sr/n))
			c.G = clamp255(float64(c.G) + amount*(float64(c.G)-sg/n))
			c.B = clamp255(float64(c.B) + amount*(float64(c.B)-sb/n))
			img.SetRGBA(x, y, c)
		}
	}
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

// AppPNG renders the static desktop/exe icon as PNG bytes.
func AppPNG(size int) ([]byte, error) {
	if size < 1 || size > 4096 {
		return nil, fmt.Errorf("图标尺寸无效: %d", size)
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, DrawApp(size)); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ICO renders a multi-size Windows .ico (PNG-compressed entries,
// supported since Vista) for the given sizes; empty sizes means
// DefaultSizes.
func ICO(connected bool, sizes []int) ([]byte, error) {
	return ico(sizes, func(size int) ([]byte, error) { return PNG(size, connected) })
}

// AppICO renders the static desktop/exe .ico (no status ring/dot,
// saturated disc at every size); empty sizes means DefaultSizes.
// This is the icon Wails embeds into MuBox.exe, so it is what the
// desktop shortcut, taskbar and Start menu show.
func AppICO(sizes []int) ([]byte, error) {
	return ico(sizes, AppPNG)
}

func ico(sizes []int, render func(int) ([]byte, error)) ([]byte, error) {
	if len(sizes) == 0 {
		sizes = DefaultSizes
	}
	images := make([][]byte, len(sizes))
	for i, size := range sizes {
		if size < 1 || size > 256 {
			return nil, fmt.Errorf("ICO 尺寸无效: %d（应为 1-256）", size)
		}
		data, err := render(size)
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
