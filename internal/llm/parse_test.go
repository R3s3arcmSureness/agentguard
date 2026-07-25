package llm

import (
	"reflect"
	"testing"
)

func TestToolCallsOpenAI(t *testing.T) {
	body := []byte(`{"choices":[{"message":{"tool_calls":[
		{"function":{"name":"read_file"}},
		{"function":{"name":"run_shell"}},
		{"function":{"name":"read_file"}}
	]}}]}`)
	got := ToolCalls(body)
	want := []string{"read_file", "run_shell"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ToolCalls openai = %v, want %v", got, want)
	}
}

func TestToolCallsOpenAILegacyFunctionCall(t *testing.T) {
	body := []byte(`{"choices":[{"message":{"function_call":{"name":"list_dir"}}}]}`)
	got := ToolCalls(body)
	want := []string{"list_dir"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ToolCalls legacy = %v, want %v", got, want)
	}
}

func TestToolCallsAnthropic(t *testing.T) {
	body := []byte(`{"content":[
		{"type":"text","text":"let me help"},
		{"type":"tool_use","name":"bash"},
		{"type":"tool_use","name":"edit_file"}
	]}`)
	got := ToolCalls(body)
	want := []string{"bash", "edit_file"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ToolCalls anthropic = %v, want %v", got, want)
	}
}

func TestToolCallsEmptyAndInvalid(t *testing.T) {
	if got := ToolCalls(nil); got != nil {
		t.Fatalf("ToolCalls(nil) = %v, want nil", got)
	}
	if got := ToolCalls([]byte("not json")); got != nil {
		t.Fatalf("ToolCalls(invalid) = %v, want nil", got)
	}
	if got := ToolCalls([]byte(`{"choices":[{"message":{}}]}`)); got != nil {
		t.Fatalf("ToolCalls(no tools) = %v, want nil", got)
	}
}

func TestRequestedToolsOpenAI(t *testing.T) {
	body := []byte(`{"tools":[
		{"type":"function","function":{"name":"get_weather"}},
		{"type":"function","function":{"name":"search"}}
	]}`)
	got := RequestedTools(body)
	want := []string{"get_weather", "search"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("RequestedTools openai = %v, want %v", got, want)
	}
}

func TestRequestedToolsAnthropicAndLegacy(t *testing.T) {
	body := []byte(`{"tools":[{"name":"bash"}],"functions":[{"name":"old_fn"}]}`)
	got := RequestedTools(body)
	want := []string{"bash", "old_fn"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("RequestedTools mixed = %v, want %v", got, want)
	}
}

func TestToolCommandsOpenAI(t *testing.T) {
	body := []byte(`{"choices":[{"message":{"tool_calls":[
		{"function":{"name":"run_shell","arguments":"{\"command\":\"rm -rf /tmp/x\"}"}},
		{"function":{"name":"read_file","arguments":"{\"path\":\"a.txt\"}"}}
	]}}]}`)
	got := ToolCommands(body)
	want := []ToolCommand{
		{Tool: "run_shell", Command: "rm", Args: []string{"-rf", "/tmp/x"}, Raw: "rm -rf /tmp/x"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ToolCommands openai = %#v, want %#v", got, want)
	}
}

func TestToolCommandsAnthropicArgv(t *testing.T) {
	body := []byte(`{"content":[
		{"type":"text","text":"running"},
		{"type":"tool_use","name":"bash","input":{"command":["bash","-c","echo hi"]}}
	]}`)
	got := ToolCommands(body)
	want := []ToolCommand{
		{Tool: "bash", Command: "bash", Args: []string{"-c", "echo", "hi"}, Raw: "bash -c echo hi"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ToolCommands anthropic = %#v, want %#v", got, want)
	}
}

func TestToolCommandsNone(t *testing.T) {
	if got := ToolCommands(nil); got != nil {
		t.Fatalf("ToolCommands(nil) = %v, want nil", got)
	}
	if got := ToolCommands([]byte("not json")); got != nil {
		t.Fatalf("ToolCommands(invalid) = %v, want nil", got)
	}
	// A tool call with no command-ish argument yields nothing.
	body := []byte(`{"choices":[{"message":{"tool_calls":[
		{"function":{"name":"read_file","arguments":"{\"path\":\"a.txt\"}"}}
	]}}]}`)
	if got := ToolCommands(body); got != nil {
		t.Fatalf("ToolCommands(no command) = %v, want nil", got)
	}
}
