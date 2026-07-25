package fileinspect

import "testing"

// pngHeader is the 8-byte PNG signature plus a bit of filler — enough for
// net/http.DetectContentType to classify the bytes as image/png.
var pngHeader = []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0, 0, 0, 0}

func TestIsTextCT(t *testing.T) {
	texts := []string{
		"text/plain; charset=utf-8",
		"application/json",
		"application/xml",
		"text/javascript",
		"application/x-sh",
	}
	for _, ct := range texts {
		if !isTextCT(ct) {
			t.Errorf("isTextCT(%q) = false, want true", ct)
		}
	}
	for _, ct := range []string{"image/png", "application/pdf", "application/octet-stream"} {
		if isTextCT(ct) {
			t.Errorf("isTextCT(%q) = true, want false", ct)
		}
	}
}

func TestIsTextCTRejectsOpenXML(t *testing.T) {
	// Office OpenXML types contain "xml" but are ZIP binaries.
	for _, ct := range []string{
		"application/vnd.openxmlformats-officedocument.wordprocessingml.document",
		"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
		"application/vnd.oasis.opendocument.text",
	} {
		if isTextCT(ct) {
			t.Errorf("isTextCT(%q) = true, want false (binary)", ct)
		}
	}
}

func TestIsImageCT(t *testing.T) {
	if !isImageCT("image/png") || !isImageCT("IMAGE/JPEG") {
		t.Fatalf("isImageCT failed on image type")
	}
	if isImageCT("text/plain") || isImageCT("application/pdf") {
		t.Fatalf("isImageCT true on non-image type")
	}
}

func TestExtFor(t *testing.T) {
	cases := map[string]struct{ filename, ct, want string }{
		"filename ext wins": {"report.PDF", "image/png", ".PDF"},
		"png from ct":        {"", "image/png", ".png"},
		"jpeg from ct":       {"", "image/jpeg", ".jpg"},
		"fallback bin":       {"", "application/octet-stream", ".bin"},
	}
	for name, c := range cases {
		if got := extFor(c.filename, c.ct); got != c.want {
			t.Errorf("%s: extFor(%q,%q) = %q, want %q", name, c.filename, c.ct, got, c.want)
		}
	}
}

func TestInspectText(t *testing.T) {
	i := New("", "")
	res := i.Inspect([]byte("hello secret world"), "notes.txt")
	if !res.Inspectable || res.Method != "text" {
		t.Fatalf("text inspect = %+v, want inspectable text", res)
	}
	if res.Text != "hello secret world" {
		t.Fatalf("text = %q, want verbatim", res.Text)
	}
}

func TestInspectEmpty(t *testing.T) {
	res := New("", "").Inspect(nil, "")
	if !res.Inspectable {
		t.Fatalf("empty inspect = %+v, want inspectable", res)
	}
}

func TestInspectImageOCRDisabled(t *testing.T) {
	// No OCR binary configured: an image is un-inspectable and the caller
	// applies its fail-closed policy.
	res := New("", "").Inspect(pngHeader, "shot.png")
	if res.Inspectable {
		t.Fatalf("image with OCR disabled = %+v, want not inspectable", res)
	}
	if res.Method != "ocr" {
		t.Fatalf("method = %q, want ocr", res.Method)
	}
}

func TestInspectUnknownBinaryNoConverter(t *testing.T) {
	// A PDF with no converter configured is un-inspectable.
	pdf := []byte("%PDF-1.4\n%âãÏÓ\n")
	res := New("tesseract", "").Inspect(pdf, "doc.pdf")
	if res.Inspectable {
		t.Fatalf("pdf with no converter = %+v, want not inspectable", res)
	}
	if res.Method != "none" {
		t.Fatalf("method = %q, want none", res.Method)
	}
}
