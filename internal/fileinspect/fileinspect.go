// Package fileinspect turns opaque file/image attachments into inspectable
// text so the guardrail scanner can look inside them. Text-like files are
// returned verbatim; images are OCR'd via a locally installed OCR binary
// (tesseract by default); other binaries (PDF/DOCX/…) are first rendered to an
// image via an optional external converter and then OCR'd.
//
// Design constraints:
//   - The core stays a pure-Go, cgo-free single binary. OCR and document
//     conversion are OPTIONAL external tools invoked as subprocesses; when they
//     are absent the attachment is reported un-inspectable and the caller
//     decides (fail-closed by policy).
//   - Attachment bytes never leave the host: OCR/conversion run locally.
package fileinspect

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// subprocessTimeout bounds how long OCR / conversion may run so a wedged
// external tool cannot hang an intercepted request indefinitely.
const subprocessTimeout = 30 * time.Second

// Result is the outcome of inspecting one attachment.
type Result struct {
	// Text is the extracted, scannable text (empty when not inspectable).
	Text string
	// Inspectable reports whether AgentGuard was able to read the content. When
	// false the caller applies its fail-closed policy (typically block).
	Inspectable bool
	// Method describes how Text was obtained: "text" | "ocr" | "convert+ocr".
	Method string
	// Detail carries a short human-readable reason (e.g. why it was not
	// inspectable) for audit/logging. Never contains attachment bytes.
	Detail string
}

// Inspector extracts text from attachments using optional external tools.
type Inspector struct {
	ocrCmd    string // OCR executable name/path, e.g. "tesseract" ("" disables OCR)
	converter string // optional doc->PNG converter command line ("" disables conversion)
}

// New builds an Inspector. ocrCmd is the OCR binary (empty disables OCR);
// converter is an optional command line that renders a document to a PNG on
// stdout (empty disables document conversion).
func New(ocrCmd, converter string) *Inspector {
	return &Inspector{ocrCmd: strings.TrimSpace(ocrCmd), converter: strings.TrimSpace(converter)}
}

// Inspect classifies data by content type and extracts text from it. filename
// is used only to give converters/temp files a sensible extension; it may be
// empty. Inspect never errors: any failure is reported as Inspectable=false.
func (i *Inspector) Inspect(data []byte, filename string) Result {
	if len(data) == 0 {
		return Result{Inspectable: true, Method: "text"} // nothing to inspect
	}
	ct := http.DetectContentType(data)
	switch {
	case isTextCT(ct):
		return Result{Text: string(data), Inspectable: true, Method: "text"}
	case isImageCT(ct):
		text, err := i.ocr(data, extFor(filename, ct))
		if err != nil {
			return Result{Inspectable: false, Method: "ocr", Detail: err.Error()}
		}
		return Result{Text: text, Inspectable: true, Method: "ocr"}
	default:
		// Non-text, non-image (PDF/DOCX/unknown binary): only inspectable when
		// an external converter is configured to render it to an image.
		if i.converter == "" {
			return Result{Inspectable: false, Method: "none", Detail: "no converter configured for " + ct}
		}
		img, err := i.convert(data, filename)
		if err != nil {
			return Result{Inspectable: false, Method: "convert", Detail: err.Error()}
		}
		text, err := i.ocr(img, ".png")
		if err != nil {
			return Result{Inspectable: false, Method: "convert+ocr", Detail: err.Error()}
		}
		return Result{Text: text, Inspectable: true, Method: "convert+ocr"}
	}
}

// ocr runs the configured OCR binary over image bytes and returns the extracted
// text. It writes the image to a temp file and invokes `<ocrCmd> <file> stdout`.
func (i *Inspector) ocr(img []byte, ext string) (string, error) {
	if i.ocrCmd == "" {
		return "", fmt.Errorf("ocr disabled")
	}
	if _, err := exec.LookPath(i.ocrCmd); err != nil {
		return "", fmt.Errorf("ocr binary %q not found: %w", i.ocrCmd, err)
	}
	f, err := os.CreateTemp("", "agentguard-ocr-*"+ext)
	if err != nil {
		return "", err
	}
	name := f.Name()
	defer os.Remove(name)
	if _, err := f.Write(img); err != nil {
		f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}

	ctx, cancel := context.WithTimeout(context.Background(), subprocessTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, i.ocrCmd, name, "stdout")
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("ocr failed: %w", err)
	}
	return string(out), nil
}

// convert renders a document to a PNG image using the configured converter. The
// converter command line is split on spaces; the input file path is appended as
// the final argument and the converter must write a PNG image to stdout.
func (i *Inspector) convert(data []byte, filename string) ([]byte, error) {
	fields := strings.Fields(i.converter)
	if len(fields) == 0 {
		return nil, fmt.Errorf("converter not configured")
	}
	if _, err := exec.LookPath(fields[0]); err != nil {
		return nil, fmt.Errorf("converter binary %q not found: %w", fields[0], err)
	}
	f, err := os.CreateTemp("", "agentguard-doc-*"+extFor(filename, ""))
	if err != nil {
		return nil, err
	}
	name := f.Name()
	defer os.Remove(name)
	if _, err := f.Write(data); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), subprocessTimeout)
	defer cancel()
	args := append(append([]string{}, fields[1:]...), name)
	cmd := exec.CommandContext(ctx, fields[0], args...)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("converter failed: %w", err)
	}
	if stdout.Len() == 0 {
		return nil, fmt.Errorf("converter produced no image output")
	}
	return stdout.Bytes(), nil
}

// isTextCT reports whether a detected content type is text-like enough to scan
// directly without OCR. Office OpenXML / ODF types contain "xml" in their
// names but are ZIP binaries, so they are explicitly excluded.
func isTextCT(ct string) bool {
	ct = strings.ToLower(ct)
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = strings.TrimSpace(ct[:i])
	}
	if strings.Contains(ct, "openxmlformats") || strings.Contains(ct, "opendocument") {
		return false
	}
	switch {
	case strings.HasPrefix(ct, "text/"),
		strings.Contains(ct, "json"),
		strings.Contains(ct, "xml"),
		strings.Contains(ct, "javascript"),
		strings.Contains(ct, "x-sh"):
		return true
	}
	return false
}

// isImageCT reports whether a detected content type is a raster image the OCR
// engine can read directly.
func isImageCT(ct string) bool {
	return strings.HasPrefix(strings.ToLower(ct), "image/")
}

// extFor returns a file extension for a temp file, preferring the filename's
// own extension and otherwise deriving one from the content type.
func extFor(filename, ct string) string {
	if e := filepath.Ext(filename); e != "" {
		return e
	}
	switch {
	case strings.Contains(ct, "png"):
		return ".png"
	case strings.Contains(ct, "jpeg"), strings.Contains(ct, "jpg"):
		return ".jpg"
	case strings.Contains(ct, "gif"):
		return ".gif"
	case strings.Contains(ct, "bmp"):
		return ".bmp"
	case strings.Contains(ct, "webp"):
		return ".webp"
	}
	return ".bin"
}
