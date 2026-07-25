// Package llm parses the JSON bodies of common LLM chat APIs (OpenAI-style and
// Anthropic-style) to extract the pieces AgentGuard reasons about: the set of
// tool/function calls an assistant is about to make, and the human-readable
// text of a request or response. Parsing is strictly best-effort: any body
// that does not match a known shape yields empty results and never errors, so
// callers can treat the LLM traffic as opaque bytes when in doubt.
package llm

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"strings"
)

// Safety limits for attachment extraction to prevent memory-exhaustion DoS
// from maliciously crafted request bodies. The proxy's MaxInspectBytes caps
// bodies earlier in the pipeline; these guards protect the parsing functions
// when called independently (e.g. in tests or tooling).
const (
	maxDecodeBytes     = 50 << 20 // 50 MB per base64 payload decode
	maxMultipartParts  = 100      // max file parts per multipart body
	maxPartBytes       = 50 << 20 // 50 MB per multipart part
)

// ToolCalls returns the names of tool/function calls found in body. It covers
// two shapes:
//
//	OpenAI:    {"choices":[{"message":{"tool_calls":[{"function":{"name":...}}]}}]}
//	           (legacy) {"choices":[{"message":{"function_call":{"name":...}}}]}
//	Anthropic: {"content":[{"type":"tool_use","name":...}]}
//
// The result is de-duplicated preserving first-seen order.
func ToolCalls(body []byte) []string {
	if len(body) == 0 {
		return nil
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(body, &root); err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(name string) {
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		out = append(out, name)
	}

	// OpenAI: choices[].message.tool_calls[].function.name
	if raw, ok := root["choices"]; ok {
		var choices []struct {
			Message struct {
				ToolCalls []struct {
					Function struct {
						Name string `json:"name"`
					} `json:"function"`
				} `json:"tool_calls"`
				FunctionCall *struct {
					Name string `json:"name"`
				} `json:"function_call"`
			} `json:"message"`
		}
		if json.Unmarshal(raw, &choices) == nil {
			for _, c := range choices {
				for _, tc := range c.Message.ToolCalls {
					add(tc.Function.Name)
				}
				if c.Message.FunctionCall != nil {
					add(c.Message.FunctionCall.Name)
				}
			}
		}
	}

	// Anthropic: content[].{type:"tool_use", name}
	if raw, ok := root["content"]; ok {
		var content []struct {
			Type string `json:"type"`
			Name string `json:"name"`
		}
		if json.Unmarshal(raw, &content) == nil {
			for _, blk := range content {
				if blk.Type == "tool_use" {
					add(blk.Name)
				}
			}
		}
	}
	return out
}

// RequestedTools returns the names of tools/functions a request advertises as
// available to the model. Covers OpenAI `tools[].function.name`, legacy
// `functions[].name`, and Anthropic `tools[].name`.
func RequestedTools(body []byte) []string {
	if len(body) == 0 {
		return nil
	}
	var root struct {
		Tools []struct {
			Name     string `json:"name"`
			Function struct {
				Name string `json:"name"`
			} `json:"function"`
		} `json:"tools"`
		Functions []struct {
			Name string `json:"name"`
		} `json:"functions"`
	}
	if err := json.Unmarshal(body, &root); err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(name string) {
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		out = append(out, name)
	}
	for _, t := range root.Tools {
		if t.Function.Name != "" {
			add(t.Function.Name) // OpenAI
		} else {
			add(t.Name) // Anthropic
		}
	}
	for _, f := range root.Functions {
		add(f.Name)
	}
	return out
}

// ToolCommand describes a command-execution tool call the model is about to
// make: the originating tool/function name plus the executable and arguments
// parsed from the call's arguments. Only tool calls carrying a recognizable
// shell/command payload are returned; informational tools (read_file, search,
// ...) produce nothing, so the sandbox gate only fires on actual execution.
type ToolCommand struct {
	Tool    string   `json:"tool"`    // tool/function name, e.g. "run_shell"
	Command string   `json:"command"` // executable, e.g. "bash" or "rm"
	Args    []string `json:"args"`    // remaining arguments (best-effort)
	Raw     string   `json:"raw"`     // full command line as provided by the model
}

// cmdArgKeys are the argument keys, in priority order, under which command-exec
// tools conventionally place the command line.
var cmdArgKeys = []string{"command", "cmd", "script", "shell", "code"}

// ToolCommands extracts the executable commands from command-running tool calls
// in body. It handles OpenAI `tool_calls[].function.{name,arguments}` (arguments
// being a JSON-encoded string) and Anthropic `content[].{tool_use, name, input}`.
// Parsing is best-effort and never errors: unrecognized shapes yield nil.
func ToolCommands(body []byte) []ToolCommand {
	if len(body) == 0 {
		return nil
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(body, &root); err != nil {
		return nil
	}
	var out []ToolCommand
	addFromArgs := func(name string, args map[string]json.RawMessage) {
		if line, ok := commandLine(args); ok {
			cmd, rest := splitCommand(line)
			if cmd != "" {
				out = append(out, ToolCommand{Tool: name, Command: cmd, Args: rest, Raw: line})
			}
		}
	}

	// OpenAI: choices[].message.tool_calls[].function.{name, arguments(string)}
	if raw, ok := root["choices"]; ok {
		var choices []struct {
			Message struct {
				ToolCalls []struct {
					Function struct {
						Name      string `json:"name"`
						Arguments string `json:"arguments"`
					} `json:"function"`
				} `json:"tool_calls"`
			} `json:"message"`
		}
		if json.Unmarshal(raw, &choices) == nil {
			for _, c := range choices {
				for _, tc := range c.Message.ToolCalls {
					var args map[string]json.RawMessage
					if json.Unmarshal([]byte(tc.Function.Arguments), &args) == nil {
						addFromArgs(tc.Function.Name, args)
					}
				}
			}
		}
	}

	// Anthropic: content[].{type:"tool_use", name, input(object)}
	if raw, ok := root["content"]; ok {
		var content []struct {
			Type  string                     `json:"type"`
			Name  string                     `json:"name"`
			Input map[string]json.RawMessage `json:"input"`
		}
		if json.Unmarshal(raw, &content) == nil {
			for _, blk := range content {
				if blk.Type == "tool_use" {
					addFromArgs(blk.Name, blk.Input)
				}
			}
		}
	}
	return out
}

// commandLine pulls the command string out of a tool call's argument object,
// checking the conventional keys. The value may be a plain string ("rm -rf x")
// or an argv array (["bash","-c","..."]), which is joined with spaces.
func commandLine(args map[string]json.RawMessage) (string, bool) {
	for _, key := range cmdArgKeys {
		raw, ok := args[key]
		if !ok {
			continue
		}
		var s string
		if json.Unmarshal(raw, &s) == nil {
			if s = strings.TrimSpace(s); s != "" {
				return s, true
			}
			continue
		}
		var arr []string
		if json.Unmarshal(raw, &arr) == nil && len(arr) > 0 {
			return strings.TrimSpace(strings.Join(arr, " ")), true
		}
	}
	return "", false
}

// splitCommand splits a command line into its executable and remaining
// whitespace-separated arguments. It is deliberately simple (no shell quoting):
// the executable name is all the sandbox allowlist needs to make a decision.
func splitCommand(line string) (cmd string, args []string) {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return "", nil
	}
	return fields[0], fields[1:]
}

// Attachment is a file or image an Agent is uploading to an LLM, extracted from
// a request body. Data holds the decoded raw bytes (never the base64 text), so
// callers can sniff its type and inspect its contents. Parsing is best-effort:
// unrecognized shapes yield no attachments and never error.
type Attachment struct {
	Kind      string `json:"kind"`       // "image" | "file" (best-effort)
	MediaType string `json:"media_type"` // declared media type, e.g. "image/png" (may be empty)
	Filename  string `json:"filename"`   // original filename when known (multipart only)
	Data      []byte `json:"-"`          // decoded raw bytes
}

// Attachments extracts file/image attachments carried inline in a JSON request
// body. It covers the two dominant shapes:
//
//	OpenAI:    messages[].content[].{type:"image_url", image_url:{url:"data:...;base64,..."}}
//	Anthropic: messages[].content[].{type:"image"|"document", source:{type:"base64", media_type, data}}
//
// Both the top-level "messages" array and a bare top-level "content" array are
// scanned. String content (the common text-only case) yields nothing.
func Attachments(body []byte) []Attachment {
	if len(body) == 0 {
		return nil
	}
	var root struct {
		Messages []struct {
			Content json.RawMessage `json:"content"`
		} `json:"messages"`
		Content json.RawMessage `json:"content"`
	}
	if err := json.Unmarshal(body, &root); err != nil {
		return nil
	}
	var out []Attachment
	parse := func(raw json.RawMessage) {
		if len(raw) == 0 {
			return
		}
		var blocks []map[string]json.RawMessage
		if json.Unmarshal(raw, &blocks) != nil {
			return // string content or unknown shape: no attachments
		}
		for _, b := range blocks {
			out = append(out, attachmentsFromBlock(b)...)
		}
	}
	for _, m := range root.Messages {
		parse(m.Content)
	}
	parse(root.Content)
	return out
}

// attachmentsFromBlock pulls any attachment out of a single content block,
// handling both the OpenAI "image_url" and Anthropic "source" conventions.
func attachmentsFromBlock(b map[string]json.RawMessage) []Attachment {
	var out []Attachment
	typ := jsonString(b["type"])

	// OpenAI: {type:"image_url", image_url:{url:"data:..."}} — image_url may
	// also be a bare string.
	if raw, ok := b["image_url"]; ok {
		var obj struct {
			URL string `json:"url"`
		}
		url := ""
		if json.Unmarshal(raw, &obj) == nil && obj.URL != "" {
			url = obj.URL
		} else {
			_ = json.Unmarshal(raw, &url)
		}
		if att, ok := attachmentFromDataURI(url); ok {
			out = append(out, att)
		}
	}

	// Anthropic: {type:"image"|"document", source:{type:"base64", media_type, data}}
	if raw, ok := b["source"]; ok {
		var src struct {
			Type      string `json:"type"`
			MediaType string `json:"media_type"`
			Data      string `json:"data"`
		}
		if json.Unmarshal(raw, &src) == nil && src.Type == "base64" && src.Data != "" {
			if data, err := base64.StdEncoding.DecodeString(strings.TrimSpace(src.Data)); err == nil {
				out = append(out, Attachment{
					Kind:      attachmentKind(src.MediaType, typ),
					MediaType: src.MediaType,
					Data:      data,
				})
			}
		}
	}
	return out
}

// attachmentFromDataURI decodes a "data:[<mediatype>][;base64],<payload>" URI.
// Only base64-encoded payloads are handled; anything else returns ok=false.
// Decodes larger than maxDecodeBytes are rejected to bound memory use.
func attachmentFromDataURI(s string) (Attachment, bool) {
	if !strings.HasPrefix(s, "data:") {
		return Attachment{}, false
	}
	s = s[len("data:"):]
	comma := strings.IndexByte(s, ',')
	if comma < 0 {
		return Attachment{}, false
	}
	meta, payload := s[:comma], s[comma+1:]
	if !strings.Contains(meta, "base64") {
		return Attachment{}, false
	}
	mediaType := meta
	if i := strings.IndexByte(meta, ';'); i >= 0 {
		mediaType = meta[:i]
	}
	trimmed := strings.TrimSpace(payload)
	// Reject payloads that would decode to more than maxDecodeBytes.
	if len(trimmed) > maxDecodeBytes {
		return Attachment{}, false
	}
	data, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		// Many data-URI generators (browser Canvas, some libraries) emit
		// unpadded (raw) base64. Fall back to RawStdEncoding so legitimate
		// images are not silently dropped.
		data, err = base64.RawStdEncoding.DecodeString(trimmed)
		if err != nil {
			return Attachment{}, false
		}
	}
	return Attachment{Kind: attachmentKind(mediaType, ""), MediaType: mediaType, Data: data}, true
}

// MultipartAttachments extracts uploaded files from a multipart/form-data body.
// The boundary is taken from contentType (the request's Content-Type header).
// Only parts that carry a filename are treated as attachments. Best-effort:
// a malformed body or missing boundary yields nothing.
func MultipartAttachments(body []byte, contentType string) []Attachment {
	if len(body) == 0 {
		return nil
	}
	_, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		return nil
	}
	boundary := params["boundary"]
	if boundary == "" {
		return nil
	}
	mr := multipart.NewReader(bytes.NewReader(body), boundary)
	var out []Attachment
	for {
		if len(out) >= maxMultipartParts {
			break // silently cap at limit
		}
		part, err := mr.NextPart()
		if err != nil {
			break
		}
		filename := part.FileName()
		if filename == "" {
			_ = part.Close()
			continue // a plain form field, not a file upload
		}
		data, err := io.ReadAll(io.LimitReader(part, maxPartBytes))
		_ = part.Close()
		if err != nil {
			continue
		}
		mt := part.Header.Get("Content-Type")
		out = append(out, Attachment{
			Kind:      attachmentKind(mt, ""),
			MediaType: mt,
			Filename:  filename,
			Data:      data,
		})
	}
	return out
}

// attachmentKind classifies an attachment as "image" or "file" from its media
// type, falling back to the declared block type ("image"/"document").
func attachmentKind(mediaType, blockType string) string {
	if strings.HasPrefix(strings.ToLower(mediaType), "image/") || blockType == "image" {
		return "image"
	}
	return "file"
}

func jsonString(raw json.RawMessage) string {
	var s string
	_ = json.Unmarshal(raw, &s)
	return s
}
