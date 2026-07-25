package llm

import (
	"bytes"
	"encoding/base64"
	"mime/multipart"
	"testing"
)

func TestAttachmentsOpenAIImageURL(t *testing.T) {
	raw := []byte("PNGDATA")
	b64 := base64.StdEncoding.EncodeToString(raw)
	body := []byte(`{"messages":[{"role":"user","content":[
		{"type":"text","text":"look at this"},
		{"type":"image_url","image_url":{"url":"data:image/png;base64,` + b64 + `"}}
	]}]}`)
	atts := Attachments(body)
	if len(atts) != 1 {
		t.Fatalf("got %d attachments, want 1", len(atts))
	}
	if atts[0].Kind != "image" || atts[0].MediaType != "image/png" {
		t.Fatalf("attachment = %+v, want image/png image", atts[0])
	}
	if !bytes.Equal(atts[0].Data, raw) {
		t.Fatalf("data = %q, want decoded %q", atts[0].Data, raw)
	}
}

func TestAttachmentsAnthropicSource(t *testing.T) {
	raw := []byte("%PDF-1.4 fake")
	b64 := base64.StdEncoding.EncodeToString(raw)
	body := []byte(`{"messages":[{"role":"user","content":[
		{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"` + b64 + `"}}
	]}]}`)
	atts := Attachments(body)
	if len(atts) != 1 {
		t.Fatalf("got %d attachments, want 1", len(atts))
	}
	if atts[0].Kind != "file" || atts[0].MediaType != "application/pdf" {
		t.Fatalf("attachment = %+v, want application/pdf file", atts[0])
	}
	if !bytes.Equal(atts[0].Data, raw) {
		t.Fatalf("data mismatch: %q", atts[0].Data)
	}
}

func TestAttachmentsTopLevelContent(t *testing.T) {
	raw := []byte("imgbytes")
	b64 := base64.StdEncoding.EncodeToString(raw)
	body := []byte(`{"content":[
		{"type":"image","source":{"type":"base64","media_type":"image/jpeg","data":"` + b64 + `"}}
	]}`)
	atts := Attachments(body)
	if len(atts) != 1 || atts[0].Kind != "image" {
		t.Fatalf("top-level content attachments = %+v", atts)
	}
}

func TestAttachmentsNoneForTextOnly(t *testing.T) {
	if got := Attachments([]byte(`{"messages":[{"role":"user","content":"just text"}]}`)); got != nil {
		t.Fatalf("text-only content = %+v, want nil", got)
	}
	if got := Attachments(nil); got != nil {
		t.Fatalf("nil body = %+v, want nil", got)
	}
	if got := Attachments([]byte("not json")); got != nil {
		t.Fatalf("invalid body = %+v, want nil", got)
	}
}

func TestMultipartAttachments(t *testing.T) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	// A file part.
	fw, _ := mw.CreateFormFile("upload", "secret.txt")
	fw.Write([]byte("file body contents"))
	// A plain field (must be ignored).
	mw.WriteField("prompt", "summarize this")
	mw.Close()

	ct := mw.FormDataContentType()
	atts := MultipartAttachments(buf.Bytes(), ct)
	if len(atts) != 1 {
		t.Fatalf("got %d multipart attachments, want 1", len(atts))
	}
	if atts[0].Filename != "secret.txt" {
		t.Fatalf("filename = %q, want secret.txt", atts[0].Filename)
	}
	if !bytes.Equal(atts[0].Data, []byte("file body contents")) {
		t.Fatalf("data = %q", atts[0].Data)
	}
}

func TestMultipartAttachmentsBadBoundary(t *testing.T) {
	if got := MultipartAttachments([]byte("stuff"), "multipart/form-data"); got != nil {
		t.Fatalf("missing boundary = %+v, want nil", got)
	}
	if got := MultipartAttachments(nil, "application/json"); got != nil {
		t.Fatalf("nil body = %+v, want nil", got)
	}
}
