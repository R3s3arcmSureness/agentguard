// Package pipeline composes policy, guardrails, and audit into a single
// decision path for each intercepted interaction.
package pipeline

import (
	"strings"

	"agentguard/internal/audit"
	"agentguard/internal/config"
	"agentguard/internal/core"
	"agentguard/internal/fileinspect"
	"agentguard/internal/guardrails"
	"agentguard/internal/llm"
	"agentguard/internal/policy"
	"agentguard/internal/sandbox"
	"agentguard/internal/vault"
)

// Pipeline evaluates interactions against policy then guardrails, emits an
// audit event, and returns the combined verdict.
type Pipeline struct {
	cfg       *config.Config
	policy    *policy.Engine
	scanner   *guardrails.Scanner
	auditLog  *audit.Logger
	vault     *vault.Vault            // nil when reversible redaction is disabled
	sandbox   *sandbox.ProcessSandbox // nil when sandbox gating is disabled
	inspector *fileinspect.Inspector  // nil when file/image scanning is disabled
}

// New wires the pipeline components. vlt may be nil (redaction falls back to an
// irreversible placeholder) and sb may be nil (tool-command gating is skipped).
func New(cfg *config.Config, pol *policy.Engine, sc *guardrails.Scanner, log *audit.Logger, vlt *vault.Vault, sb *sandbox.ProcessSandbox) *Pipeline {
	p := &Pipeline{cfg: cfg, policy: pol, scanner: sc, auditLog: log, vault: vlt, sandbox: sb}
	if cfg.Guardrails.Enabled && cfg.Guardrails.ScanFiles {
		p.inspector = fileinspect.New(cfg.Guardrails.OCRCommand, cfg.Guardrails.FileConverter)
	}
	return p
}

// Process runs the full request decision path: authorization then content
// guardrails. Used for the request direction of an interaction.
func (p *Pipeline) Process(in *core.Interaction) core.Verdict {
	if in == nil {
		return core.Verdict{Action: core.ActionAllow, Reason: "nil interaction"}
	}
	v := core.Verdict{Action: core.ActionAllow, Reason: "allowed"}

	// 1. Authorization.
	dec := p.policy.Evaluate(policy.Request{
		Process:  procLabel(in),
		Endpoint: in.Endpoint,
		Tool:     in.Tool,
	})
	if !dec.Allowed {
		v.Action = core.ActionBlock
		v.Reason = "policy denied by rule: " + dec.Rule
		p.audit(in, v)
		return v
	}

	// 2. Content guardrails.
	p.applyGuardrails(in, &v)
	// 3. File / image attachment inspection (request direction only). Skipped
	// when the body already blocked on inline content.
	if v.Action != core.ActionBlock {
		p.applyFileGuardrails(in, &v)
	}
	p.audit(in, v)
	return v
}

// ProcessResponse runs content guardrails over a response body. Authorization
// already happened on the request, so the response path is guardrails-only. On
// ActionBlock the caller must not forward the body to the client.
func (p *Pipeline) ProcessResponse(in *core.Interaction) core.Verdict {
	if in == nil {
		return core.Verdict{Action: core.ActionAllow, Reason: "nil interaction"}
	}
	v := core.Verdict{Action: core.ActionAllow, Reason: "allowed"}
	p.applyGuardrails(in, &v)
	p.audit(in, v)
	return v
}

// CheckTools authorizes a set of tool/function calls (typically extracted from
// an LLM response) against the policy engine. It returns false with the reason
// on the first denied tool, emitting an audit event for the denial.
func (p *Pipeline) CheckTools(in *core.Interaction, tools []string) (allowed bool, reason string) {
	if in == nil {
		return true, ""
	}
	for _, tool := range tools {
		dec := p.policy.Evaluate(policy.Request{
			Process:  procLabel(in),
			Endpoint: in.Endpoint,
			Tool:     tool,
		})
		if !dec.Allowed {
			p.auditTool(in, tool, core.ActionBlock, "tool denied by rule: "+dec.Rule)
			return false, "tool '" + tool + "' denied by rule: " + dec.Rule
		}
		p.auditTool(in, tool, core.ActionAllow, "tool authorized: "+dec.Rule)
	}
	return true, ""
}

// applyGuardrails scans in.Body and updates v with the strongest action.
func (p *Pipeline) applyGuardrails(in *core.Interaction, v *core.Verdict) {
	if !p.cfg.Guardrails.Enabled {
		return
	}
	findings := p.scanner.Scan(in.Body)
	v.Findings = findings
	switch p.decideFromFindings(findings) {
	case core.ActionBlock:
		v.Action = core.ActionBlock
		v.Reason = "guardrail blocked: " + summarize(findings)
	case core.ActionRedact:
		// Never downgrade a policy block to redact: if policy already
		// decided to block, guardrails may only escalate further.
		if v.Action != core.ActionBlock {
			v.Action = core.ActionRedact
			v.Reason = "guardrail redacted: " + summarize(findings)
			v.Redacted = p.redact(in, findings)
		}
	}
}

// redact produces the sanitized body for a redact verdict. On the request
// direction with reversible redaction enabled and a vault available, sensitive
// spans become stable vault tokens (restorable when the response echoes them
// back); otherwise it falls back to the irreversible placeholder. A vault write
// error degrades safely to the placeholder for that span so a storage hiccup
// never leaks the original value.
func (p *Pipeline) redact(in *core.Interaction, findings []core.Finding) []byte {
	if in.Direction == "request" && p.cfg.Guardrails.Reversible && p.vault != nil {
		return guardrails.RedactFunc(in.Body, findings, func(f core.Finding, matched string) []byte {
			tok, err := p.vault.Tokenize(matched, f.Category)
			if err != nil {
				return []byte("[REDACTED:" + f.Category + "]")
			}
			return []byte(tok)
		})
	}
	return guardrails.Redact(in.Body, findings)
}

// applyFileGuardrails inspects file/image attachments carried in a request body
// and updates v. Because sensitive spans cannot be masked inside an image or an
// opaque file, and OCR-text offsets do not map back to the original bytes, the
// only outcomes are allow or block. Un-inspectable attachments (OCR
// unavailable/failed, unrecognized binary with no converter) are treated
// fail-closed per OnUninspectable. The first blocking attachment stops scanning.
func (p *Pipeline) applyFileGuardrails(in *core.Interaction, v *core.Verdict) {
	if p.inspector == nil || in.Direction != "request" {
		return
	}
	atts := llm.Attachments(in.Body)
	ct := strings.ToLower(strings.TrimSpace(in.Meta["Content-Type"]))
	switch {
	case strings.Contains(ct, "multipart/form-data"):
		atts = append(atts, llm.MultipartAttachments(in.Body, in.Meta["Content-Type"])...)
	case strings.HasPrefix(ct, "image/"), strings.Contains(ct, "octet-stream"):
		// A raw file/image posted as the request body itself.
		if len(in.Body) > 0 {
			kind := "file"
			if strings.HasPrefix(ct, "image/") {
				kind = "image"
			}
			atts = append(atts, llm.Attachment{Kind: kind, MediaType: ct, Data: in.Body})
		}
	}
	if len(atts) == 0 {
		return
	}
	for _, att := range atts {
		label := attachmentLabel(att)
		// Enforce MaxInspectBytes on each attachment before handing
		// data to OCR / conversion. Oversized attachments are treated
		// as un-inspectable (fail-closed per policy).
		maxBytes := p.cfg.MaxInspectBytes
		if maxBytes <= 0 {
			maxBytes = 10 << 20
		}
		if int64(len(att.Data)) > maxBytes {
			if core.Action(strings.ToLower(p.cfg.Guardrails.OnUninspectable)) == core.ActionBlock {
				v.Action = core.ActionBlock
				v.Reason = "file too large to inspect, blocked (fail-closed): " + label
				p.auditFile(in, core.ActionBlock, v.Reason)
				return
			}
			continue
		}
		res := p.inspector.Inspect(att.Data, att.Filename)
		if !res.Inspectable {
			if core.Action(strings.ToLower(p.cfg.Guardrails.OnUninspectable)) == core.ActionBlock {
				v.Action = core.ActionBlock
				v.Reason = "file un-inspectable, blocked (fail-closed): " + label + " [" + res.Detail + "]"
				p.auditFile(in, core.ActionBlock, v.Reason)
				return
			}
			continue
		}
		findings := p.scanner.Scan([]byte(res.Text))
		if len(findings) == 0 {
			continue
		}
		if core.Action(strings.ToLower(p.cfg.Guardrails.OnFileSensitive)) == core.ActionAllow {
			continue
		}
		// "redact" is not representable inside a file/image, so block.
		v.Action = core.ActionBlock
		v.Findings = append(v.Findings, findings...)
		v.Reason = "file blocked (" + res.Method + "): " + label + " contains " + summarize(findings)
		p.auditFile(in, core.ActionBlock, v.Reason)
		return
	}
}

// attachmentLabel builds a short, non-sensitive identifier for an attachment
// for use in verdict reasons and audit events.
func attachmentLabel(att llm.Attachment) string {
	parts := []string{att.Kind}
	if att.MediaType != "" {
		parts = append(parts, att.MediaType)
	}
	if att.Filename != "" {
		parts = append(parts, att.Filename)
	}
	return strings.Join(parts, "/")
}

// CheckToolCommands gates command-execution tool calls against the sandbox
// allowlist. Because AgentGuard is a passive proxy it cannot run the command on
// the Agent's behalf; instead it validates each intercepted command and refuses
// the response when a command falls outside the sandbox allowlist, so the Agent
// never receives authorization to run it. Returns false with a reason on the
// first disallowed command. A nil sandbox or a disabled sandbox allows all.
func (p *Pipeline) CheckToolCommands(in *core.Interaction, cmds []llm.ToolCommand) (allowed bool, reason string) {
	if in == nil {
		return true, ""
	}
	if p.sandbox == nil || !p.cfg.Sandbox.Enabled {
		return true, ""
	}
	for _, c := range cmds {
		if err := p.sandbox.Check(c.Command); err != nil {
			p.auditTool(in, c.Tool, core.ActionBlock, "sandbox refused command: "+err.Error())
			return false, "tool '" + c.Tool + "' command '" + c.Command + "' refused: " + err.Error()
		}
		p.auditTool(in, c.Tool, core.ActionAllow, "sandbox allowed command: "+c.Command)
	}
	return true, ""
}

// RestoreResponse replaces vault tokens in a response body with their original
// values before the body reaches the trusted local Agent, completing the
// reversible-redaction round trip. A nil vault or reversible disabled returns
// the body unchanged.
func (p *Pipeline) RestoreResponse(body []byte) []byte {
	if p.vault == nil || !p.cfg.Guardrails.Reversible {
		return body
	}
	return p.vault.Detokenize(body)
}

func procLabel(in *core.Interaction) string {
	if in.Process != nil {
		return in.Process.Label
	}
	return ""
}

// decideFromFindings maps findings to the strongest configured action.
func (p *Pipeline) decideFromFindings(findings []core.Finding) core.Action {
	strongest := core.ActionAllow
	for _, f := range findings {
		var configured string
		switch f.Category {
		case "secret":
			configured = p.cfg.Guardrails.OnSecret
		case "pii":
			configured = p.cfg.Guardrails.OnPII
		case "prompt-injection":
			configured = p.cfg.Guardrails.OnInjection
		}
		strongest = escalate(strongest, core.Action(strings.ToLower(configured)))
	}
	return strongest
}

// actionRank maps core actions to a numeric severity for escalation comparisons.
var actionRank = map[core.Action]int{core.ActionAllow: 0, core.ActionRedact: 1, core.ActionBlock: 2}

// escalate returns the more restrictive of two actions (block > redact > allow).
func escalate(a, b core.Action) core.Action {
	if actionRank[b] > actionRank[a] {
		return b
	}
	return a
}

func summarize(findings []core.Finding) string {
	seen := map[string]bool{}
	var cats []string
	for _, f := range findings {
		if !seen[f.Category] {
			seen[f.Category] = true
			cats = append(cats, f.Category)
		}
	}
	return strings.Join(cats, ",")
}

func (p *Pipeline) audit(in *core.Interaction, v core.Verdict) {
	if p.auditLog != nil {
		p.auditLog.Emit(audit.FromVerdict(in, v))
	}
}

// auditDecision emits a per-item allow/block audit event. kind is the event
// prefix ("tool" or "file"); tool names the tool involved (empty for file
// events). A block is recorded at high severity, an allow at info.
func (p *Pipeline) auditDecision(in *core.Interaction, kind, tool string, action core.Action, reason string) {
	if p.auditLog == nil {
		return
	}
	ev := audit.Event{
		ID:       audit.NewEventID(),
		Time:     in.Time,
		Endpoint: in.Endpoint,
		Provider: in.Provider,
		Tool:     tool,
		Action:   action,
		Reason:   reason,
		Severity: core.SeverityInfo,
	}
	// Propagate causal trace context from interaction metadata so
	// per-item tool/file audit events remain linked to the interaction
	// chain (ARGUS/PACT trace model).
	if in.Meta != nil {
		ev.TraceID = in.Meta["trace_id"]
		ev.ParentID = in.Meta["parent_id"]
		ev.RequestID = in.Meta["request_id"]
		if ev.TraceID == "" && in.Meta["traceparent"] != "" {
			ev.TraceID, ev.ParentID = audit.ParseTraceParent(in.Meta["traceparent"])
		}
	}
	if action == core.ActionBlock {
		ev.Event = kind + ".blocked"
		ev.Severity = core.SeverityHigh
	} else {
		ev.Event = kind + ".allowed"
	}
	if in.Process != nil {
		ev.Process = in.Process.Label
		ev.PID = in.Process.PID
	}
	p.auditLog.Emit(ev)
}

// auditTool emits an event for a tool/command authorization decision.
func (p *Pipeline) auditTool(in *core.Interaction, tool string, action core.Action, reason string) {
	p.auditDecision(in, "tool", tool, action, reason)
}

// auditFile emits an event for a file/image attachment decision.
func (p *Pipeline) auditFile(in *core.Interaction, action core.Action, reason string) {
	p.auditDecision(in, "file", "", action, reason)
}
