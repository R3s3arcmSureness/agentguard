package pipeline

import (
	"encoding/base64"
	"testing"

	"agentguard/internal/config"
	"agentguard/internal/core"
)

// secretText contains a token the guardrail scanner flags as a secret.
const secretText = "api key sk-abcdefghijklmnopqrstuvwxyz012345"

// jsonImageBody builds an OpenAI-style request carrying a base64 attachment of
// the given media type and raw bytes.
func jsonImageBody(mediaType string, raw []byte) []byte {
	b64 := base64.StdEncoding.EncodeToString(raw)
	return []byte(`{"messages":[{"role":"user","content":[` +
		`{"type":"text","text":"inspect this"},` +
		`{"type":"image_url","image_url":{"url":"data:` + mediaType + `;base64,` + b64 + `"}}` +
		`]}]}`)
}

func TestFileGuardrailSensitiveTextBlocks(t *testing.T) {
	cfg := config.Default()
	cfg.Guardrails.OCRCommand = "" // irrelevant: text files need no OCR
	p := newTestPipeline(cfg)
	// A text/plain "file" whose extracted text carries a secret.
	body := jsonImageBody("text/plain", []byte(secretText))
	in := &core.Interaction{Direction: "request", Endpoint: "api.openai.com", Body: body}
	v := p.Process(in)
	if v.Action != core.ActionBlock {
		t.Fatalf("expected block for sensitive file, got %s (%s)", v.Action, v.Reason)
	}
}

func TestFileGuardrailSensitiveTextAllowedWhenConfigured(t *testing.T) {
	cfg := config.Default()
	cfg.Guardrails.OnFileSensitive = "allow"
	p := newTestPipeline(cfg)
	body := jsonImageBody("text/plain", []byte(secretText))
	in := &core.Interaction{Direction: "request", Endpoint: "api.openai.com", Body: body}
	v := p.Process(in)
	if v.Action == core.ActionBlock {
		t.Fatalf("expected allow when on_file_sensitive=allow, got block (%s)", v.Reason)
	}
}

func TestFileGuardrailUninspectableBlocksFailClosed(t *testing.T) {
	cfg := config.Default()
	cfg.Guardrails.OCRCommand = "" // OCR disabled -> image un-inspectable
	cfg.Guardrails.OnUninspectable = "block"
	p := newTestPipeline(cfg)
	png := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0, 0, 0, 0}
	body := jsonImageBody("image/png", png)
	in := &core.Interaction{Direction: "request", Endpoint: "api.openai.com", Body: body}
	v := p.Process(in)
	if v.Action != core.ActionBlock {
		t.Fatalf("expected fail-closed block for un-inspectable image, got %s (%s)", v.Action, v.Reason)
	}
}

func TestFileGuardrailUninspectableAllowedWhenConfigured(t *testing.T) {
	cfg := config.Default()
	cfg.Guardrails.OCRCommand = ""
	cfg.Guardrails.OnUninspectable = "allow"
	p := newTestPipeline(cfg)
	png := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0, 0, 0, 0}
	body := jsonImageBody("image/png", png)
	in := &core.Interaction{Direction: "request", Endpoint: "api.openai.com", Body: body}
	v := p.Process(in)
	if v.Action == core.ActionBlock {
		t.Fatalf("expected allow when on_uninspectable=allow, got block (%s)", v.Reason)
	}
}

func TestFileGuardrailSkippedWhenScanFilesOff(t *testing.T) {
	cfg := config.Default()
	cfg.Guardrails.ScanFiles = false // inspector not constructed
	p := newTestPipeline(cfg)
	png := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0, 0, 0, 0}
	body := jsonImageBody("image/png", png)
	in := &core.Interaction{Direction: "request", Endpoint: "api.openai.com", Body: body}
	v := p.Process(in)
	if v.Action == core.ActionBlock {
		t.Fatalf("expected no file inspection when scan_files=off, got block (%s)", v.Reason)
	}
}

func TestFileGuardrailRawImageBody(t *testing.T) {
	cfg := config.Default()
	cfg.Guardrails.OCRCommand = "" // image un-inspectable -> fail-closed block
	p := newTestPipeline(cfg)
	png := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0, 0, 0, 0}
	in := &core.Interaction{
		Direction: "request",
		Endpoint:  "api.openai.com",
		Body:      png,
		Meta:      map[string]string{"Content-Type": "image/png"},
	}
	v := p.Process(in)
	if v.Action != core.ActionBlock {
		t.Fatalf("expected fail-closed block for raw image body, got %s (%s)", v.Action, v.Reason)
	}
}
