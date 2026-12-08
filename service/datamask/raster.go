package datamask

import (
	"bytes"
	"encoding/base64"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"strings"

	_ "golang.org/x/image/bmp"
	_ "golang.org/x/image/tiff"
	_ "golang.org/x/image/webp"
)

const (
	// maxRasterBase64Chars aligns with DefaultMaxReplaceBodyBytes to prevent
	// unbounded CPU/memory work on hostile base64 blobs.
	maxRasterBase64Chars = 24 << 20
	// maxRasterDecodedBytes bounds raw decoded image size verified in memory.
	maxRasterDecodedBytes = 16 << 20
	// maxRasterDimension and maxRasterPixels prevent decompression-bomb images
	// from exhausting memory during bounded pixel verification.
	maxRasterDimension = 16384
	maxRasterPixels    = 64 * 1000 * 1000
)

// NormalizeRasterMIME returns the canonical allowed raster MIME type and true
// iff mime is in the explicit raster whitelist (SVG and non-image MIMEs are
// strictly rejected).
func NormalizeRasterMIME(mime string) (string, bool) {
	m := strings.ToLower(strings.TrimSpace(mime))
	if semi := strings.IndexByte(m, ';'); semi >= 0 {
		m = strings.TrimSpace(m[:semi])
	}
	switch m {
	case "image/png", "image/webp", "image/gif", "image/bmp", "image/tiff", "image/avif", "image/heic", "image/heif":
		return m, true
	case "image/jpeg", "image/jpg":
		return "image/jpeg", true
	default:
		return "", false
	}
}

// IsAllowedRasterMIME reports whether mime is on the strict raster image whitelist.
func IsAllowedRasterMIME(mime string) bool {
	_, ok := NormalizeRasterMIME(mime)
	return ok
}

// VerifyRasterDataURL validates that s is a strict data:<raster-mime>;base64,<b64>
// URI whose decoded bytes prove a genuine decodable raster image matching the declared MIME.
func VerifyRasterDataURL(s string) (string, bool) {
	if !strings.HasPrefix(s, "data:") {
		return "", false
	}
	headerWindow := min(len(s), 128)
	idx := strings.Index(s[:headerWindow], ";base64,")
	if idx <= len("data:") {
		return "", false
	}
	declaredMIME := s[len("data:"):idx]
	payload := s[idx+len(";base64,"):]
	return VerifyRasterBase64(declaredMIME, payload)
}

// VerifyRasterBase64 validates syntactic base64 integrity across the entire
// payload and runs bounded raster decoding against declaredMIME.
func VerifyRasterBase64(declaredMIME, b64 string) (string, bool) {
	canonMIME, ok := NormalizeRasterMIME(declaredMIME)
	if !ok {
		return "", false
	}
	if len(b64) == 0 || len(b64) > maxRasterBase64Chars {
		return "", false
	}

	// Validate full base64 alphabet and strip allowed line breaks. Reject
	// interior '=' padding or raw text.
	cleaned := make([]byte, 0, len(b64))
	padCount := 0
	for i := range len(b64) {
		b := b64[i]
		if b == '\r' || b == '\n' {
			continue
		}
		if b == '=' {
			padCount++
			if padCount > 2 {
				return "", false
			}
			cleaned = append(cleaned, b)
			continue
		}
		if padCount > 0 {
			return "", false
		}
		if isASCIIAlnum(b) || b == '+' || b == '/' {
			cleaned = append(cleaned, b)
			continue
		}
		return "", false
	}
	if len(cleaned) < 8 || len(cleaned)%4 != 0 {
		return "", false
	}
	if base64.StdEncoding.DecodedLen(len(cleaned)) > maxRasterDecodedBytes+2 {
		return "", false
	}
	decoded := make([]byte, base64.StdEncoding.DecodedLen(len(cleaned)))
	n, err := base64.StdEncoding.Decode(decoded, cleaned)
	if err != nil || n < 8 || n > maxRasterDecodedBytes {
		return "", false
	}
	return VerifyRasterImageBytes(canonMIME, decoded[:n])
}

// VerifyRasterImageBytes confirms raw bytes decode as a real raster image whose
// detected format strictly matches declaredMIME (or any verifiable raster format
// when declaredMIME is empty, returning the detected canonical MIME).
func VerifyRasterImageBytes(declaredMIME string, raw []byte) (string, bool) {
	if len(raw) < 8 || len(raw) > maxRasterDecodedBytes {
		return "", false
	}
	var wantMIME string
	if declaredMIME != "" {
		var ok bool
		wantMIME, ok = NormalizeRasterMIME(declaredMIME)
		if !ok {
			return "", false
		}
	}

	detected, ok := detectVerifiedRasterMIME(raw)
	if !ok {
		return "", false
	}
	if wantMIME != "" && detected != wantMIME {
		return "", false
	}
	return detected, true
}

func detectVerifiedRasterMIME(raw []byte) (string, bool) {
	// Reject obvious markup/text/PDF smuggling headers immediately.
	trimmed := bytes.TrimSpace(raw[:min(len(raw), 64)])
	if len(trimmed) == 0 || trimmed[0] == '<' || bytes.HasPrefix(trimmed, []byte("%PDF-")) {
		return "", false
	}

	// ISO BMFF containers (AVIF / HEIC / HEIF) have no bitstream image decoder
	// in Go stdlib / golang.org/x/image, so container metadata alone cannot
	// prove that mdat contains a valid image item rather than corrupt or
	// smuggled bytes. Fail closed (422) until a real bounded decoder is present.

	// Verify BOTH magic bytes AND bounded image.DecodeConfig before pixel decode.
	cfg, format, err := image.DecodeConfig(bytes.NewReader(raw))
	if err != nil || cfg.Width <= 0 || cfg.Height <= 0 {
		return "", false
	}
	if cfg.Width > maxRasterDimension || cfg.Height > maxRasterDimension ||
		int64(cfg.Width)*int64(cfg.Height) > maxRasterPixels {
		return "", false
	}
	var mime string
	switch format {
	case "png":
		if len(raw) >= 8 && bytes.Equal(raw[:8], []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}) {
			mime = "image/png"
		}
	case "jpeg":
		if len(raw) >= 3 && raw[0] == 0xff && raw[1] == 0xd8 && raw[2] == 0xff {
			mime = "image/jpeg"
		}
	case "gif":
		if len(raw) >= 6 && (bytes.Equal(raw[:6], []byte("GIF87a")) || bytes.Equal(raw[:6], []byte("GIF89a"))) {
			mime = "image/gif"
		}
	case "webp":
		if len(raw) >= 12 && bytes.Equal(raw[:4], []byte("RIFF")) && bytes.Equal(raw[8:12], []byte("WEBP")) {
			mime = "image/webp"
		}
	case "bmp":
		if len(raw) >= 2 && raw[0] == 'B' && raw[1] == 'M' {
			mime = "image/bmp"
		}
	case "tiff":
		if len(raw) >= 4 && (bytes.Equal(raw[:4], []byte{'I', 'I', '*', 0x00}) || bytes.Equal(raw[:4], []byte{'M', 'M', 0x00, '*'})) {
			mime = "image/tiff"
		}
	}
	if mime == "" {
		return "", false
	}
	// Prove the full raster bitstream actually decodes (rejects header-only
	// fakes and truncated/corrupt image bodies).
	img, decodedFmt, decErr := image.Decode(bytes.NewReader(raw))
	if decErr != nil || img == nil || decodedFmt != format {
		return "", false
	}
	return mime, true
}
