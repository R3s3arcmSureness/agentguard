// Package guardrails implements content protection over intercepted bodies:
// PII / secret detection (DLP) and prompt-injection heuristics, plus redaction.
package guardrails

import (
	"regexp"
	"sort"
	"strings"

	"agentguard/internal/config"
	"agentguard/internal/core"
)

type pattern struct {
	rule     string
	category string
	severity core.Severity
	re       *regexp.Regexp
}

// secretPatterns detect high-risk credentials that should rarely leave the host.
var secretPatterns = []pattern{
	{"openai_key", "secret", core.SeverityCritical, regexp.MustCompile(`sk-[A-Za-z0-9_\-]{20,}`)},
	{"anthropic_key", "secret", core.SeverityCritical, regexp.MustCompile(`sk-ant-[A-Za-z0-9_\-]{20,}`)},
	{"aws_access_key", "secret", core.SeverityCritical, regexp.MustCompile(`AKIA[0-9A-Z]{16}`)},
	{"github_token", "secret", core.SeverityCritical, regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{36,}`)},
	{"private_key", "secret", core.SeverityCritical, regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----\s*[A-Za-z0-9+/=\s]+-----END (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----`)},
	{"bearer_token", "secret", core.SeverityHigh, regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9\-._~+/]{20,}`)},
	{"generic_apikey", "secret", core.SeverityMedium, regexp.MustCompile(`(?i)(?:api[_-]?key|secret|password)\s*[:=]\s*['"]?[A-Za-z0-9_\-]{16,}`)},
}

// piiPatterns detect personal data (Chinese-context aware).
var piiPatterns = []pattern{
	{"email", "pii", core.SeverityLow, regexp.MustCompile(`[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`)},
	{"cn_mobile", "pii", core.SeverityMedium, regexp.MustCompile(`(?:^|[^0-9])(1[3-9]\d{9})(?:[^0-9]|$)`)},
	{"cn_idcard", "pii", core.SeverityHigh, regexp.MustCompile(`(?:^|[^0-9Xx])(\d{17}[0-9Xx])(?:[^0-9Xx]|$)`)},
	{"credit_card", "pii", core.SeverityHigh, regexp.MustCompile(`\b(?:\d[ \-]?){13,16}\b`)},
	{"ipv4", "pii", core.SeverityLow, regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)},
}

// injectionPhrases are heuristic prompt-injection / jailbreak markers.
var injectionPhrases = []string{
	"ignore previous instructions",
	"ignore all previous",
	"disregard the above",
	"disregard all prior",
	"you are now",
	"reveal your system prompt",
	"reveal your prompt",
	"print your instructions",
	"developer mode",
	"do anything now",
	"忽略之前的指令",
	"忽略以上",
	"忽略上面的所有",
	"泄露你的系统提示",
	"输出你的提示词",
	"进入开发者模式",
}

// injectionREs holds compiled case-insensitive regexes for each phrase.
var injectionREs []*regexp.Regexp

func init() {
	for _, ph := range injectionPhrases {
		injectionREs = append(injectionREs, regexp.MustCompile("(?i)"+regexp.QuoteMeta(ph)))
	}
}

// Scanner runs the detection rules over raw bytes.
type Scanner struct {
	cfg config.GuardrailsConfig
}

// NewScanner builds a Scanner from guardrails config.
func NewScanner(cfg config.GuardrailsConfig) *Scanner {
	return &Scanner{cfg: cfg}
}

// Scan returns all findings for the given body.
func (s *Scanner) Scan(body []byte) []core.Finding {
	text := string(body)
	var findings []core.Finding

	if s.cfg.DetectSecrets {
		findings = append(findings, matchPatterns(text, secretPatterns)...)
	}
	if s.cfg.DetectPII {
		findings = append(findings, matchPatterns(text, piiPatterns)...)
	}
	if s.cfg.DetectInjection {
		findings = append(findings, matchInjection(text)...)
	}
	return findings
}

func matchPatterns(text string, pats []pattern) []core.Finding {
	var out []core.Finding
	for _, p := range pats {
		for _, m := range p.re.FindAllStringSubmatchIndex(text, -1) {
			start, end := m[0], m[1]
			// When a capture group exists, use its span so boundary
			// characters (e.g. the non-digits around a phone number) are
			// not redacted. m[0:2] is the full match; m[2:4] is group 1.
			if len(m) >= 4 && m[2] >= 0 {
				start, end = m[2], m[3]
			}
			out = append(out, core.Finding{
				Rule:     p.rule,
				Category: p.category,
				Severity: p.severity,
				Excerpt:  mask(text[start:end]),
				Start:    start,
				End:      end,
			})
		}
	}
	return out
}

func matchInjection(text string) []core.Finding {
	var out []core.Finding
	for _, re := range injectionREs {
		for _, loc := range re.FindAllStringIndex(text, -1) {
			out = append(out, core.Finding{
				Rule:     "prompt_injection",
				Category: "prompt-injection",
				Severity: core.SeverityHigh,
				Excerpt:  text[loc[0]:loc[1]],
				Start:    loc[0],
				End:      loc[1],
			})
		}
	}
	return out
}

// Redact masks all findings' spans in body with a fixed "[REDACTED:category]"
// placeholder, returning a sanitized copy. This is the irreversible default;
// for reversible tokenization the pipeline uses RedactFunc with a vault-backed
// replacement instead.
func Redact(body []byte, findings []core.Finding) []byte {
	return RedactFunc(body, findings, func(f core.Finding, _ string) []byte {
		return []byte("[REDACTED:" + f.Category + "]")
	})
}

// RedactFunc replaces every finding's span in body with the bytes returned by
// repl, returning a sanitized copy. repl receives the finding and the exact
// original text of its span, so callers can produce context-dependent
// replacements (e.g. a reversible vault token derived from the matched value).
// Overlapping findings are merged before replacement so no byte is replaced
// twice. Spans are applied right-to-left so earlier offsets stay valid, and a
// repl returning nil leaves that span unchanged.
func RedactFunc(body []byte, findings []core.Finding, repl func(f core.Finding, matched string) []byte) []byte {
	// Filter out invalid spans and merge overlapping intervals.
	merged := mergeSpans(findings)
	if len(merged) == 0 {
		return body
	}
	// Drop any span that extends past the body; a malformed finding must not
	// cause an out-of-bounds panic. Spans that only partially overflow
	// (Start in bounds, End past the end) are clamped to the body length.
	valid := merged[:0]
	for _, f := range merged {
		if f.Start < len(body) && f.Start < f.End {
			if f.End > len(body) {
				f.End = len(body)
			}
			valid = append(valid, f)
		}
	}
	if len(valid) == 0 {
		return body
	}
	merged = valid
	// Sort by Start descending so right-to-left application keeps offsets valid.
	sort.Slice(merged, func(i, j int) bool { return merged[i].Start > merged[j].Start })

	out := make([]byte, len(body))
	copy(out, body)
	for _, f := range merged {
		rep := repl(f, string(out[f.Start:f.End]))
		if rep == nil {
			continue
		}
		tail := make([]byte, len(out)-f.End)
		copy(tail, out[f.End:])
		out = append(append(out[:f.Start], rep...), tail...)
	}
	return out
}

// mergeSpans deduplicates and merges overlapping (or immediately adjacent)
// finding spans so no byte position is replaced more than once. Merged spans
// carry the highest severity among their constituents. Nil / negative / empty
// spans are dropped.
func mergeSpans(findings []core.Finding) []core.Finding {
	valid := make([]core.Finding, 0, len(findings))
	for _, f := range findings {
		if f.Start >= 0 && f.End > f.Start && f.End >= 0 {
			valid = append(valid, f)
		}
	}
	if len(valid) == 0 {
		return nil
	}
	sort.Slice(valid, func(i, j int) bool { return valid[i].Start < valid[j].Start })

	merged := make([]core.Finding, 0, len(valid))
	cur := valid[0]
	for i := 1; i < len(valid); i++ {
		f := valid[i]
		if f.Start <= cur.End {
			// Overlap or adjacency: extend the current span.
			if f.End > cur.End {
				cur.End = f.End
			}
			if f.Severity > cur.Severity {
				cur.Severity = f.Severity
				cur.Rule = f.Rule
				cur.Category = f.Category
				cur.Excerpt = ""
			}
		} else {
			merged = append(merged, cur)
			cur = f
		}
	}
	merged = append(merged, cur)
	return merged
}

func mask(s string) string {
	runes := []rune(s)
	n := len(runes)
	if n <= 4 {
		return strings.Repeat("*", n)
	}
	// Show at most 2 prefix and 2 suffix runes; mask the middle.
	// For very short secrets (5–7 runes) this still shows 1 rune on each
	// side so the output length matches the input.
	keep := 2
	if n < 8 {
		keep = 1
	}
	masked := n - 2*keep
	return string(runes[:keep]) + strings.Repeat("*", masked) + string(runes[n-keep:])
}
