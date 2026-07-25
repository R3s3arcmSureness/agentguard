package config

import "testing"

func TestDefaultFileScanFields(t *testing.T) {
	c := Default()
	if !c.Guardrails.ScanFiles {
		t.Fatalf("ScanFiles default = false, want true")
	}
	if c.Guardrails.OCRCommand != "tesseract" {
		t.Fatalf("OCRCommand default = %q, want tesseract", c.Guardrails.OCRCommand)
	}
	if c.Guardrails.FileConverter != "" {
		t.Fatalf("FileConverter default = %q, want empty", c.Guardrails.FileConverter)
	}
	if c.Guardrails.OnFileSensitive != "block" {
		t.Fatalf("OnFileSensitive default = %q, want block", c.Guardrails.OnFileSensitive)
	}
	if c.Guardrails.OnUninspectable != "block" {
		t.Fatalf("OnUninspectable default = %q, want block", c.Guardrails.OnUninspectable)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("default config invalid: %v", err)
	}
}

func TestValidateFileActions(t *testing.T) {
	c := Default()
	c.Guardrails.OnFileSensitive = "bogus"
	if err := c.Validate(); err == nil {
		t.Fatalf("expected error for invalid on_file_sensitive")
	}

	c = Default()
	c.Guardrails.OnUninspectable = "bogus"
	if err := c.Validate(); err == nil {
		t.Fatalf("expected error for invalid on_uninspectable")
	}

	// "allow" and "block" are both valid; "redact" is accepted by Validate
	// (the pipeline treats file "redact" as "block").
	for _, action := range []string{"allow", "redact", "block"} {
		c = Default()
		c.Guardrails.OnFileSensitive = action
		c.Guardrails.OnUninspectable = action
		if err := c.Validate(); err != nil {
			t.Fatalf("action %q rejected: %v", action, err)
		}
	}
}
