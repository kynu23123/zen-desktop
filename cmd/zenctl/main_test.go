package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/irbis-sh/zen-desktop/internal/forkbackend"
)

func TestRuleCommandsRequireApprovalAndRollbackAcrossRuns(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	call := func(args ...string) (int, string, string) {
		var stdout, stderr bytes.Buffer
		code := run(t.Context(), append([]string{"-state", dir}, args...), &stdout, &stderr)
		return code, stdout.String(), stderr.String()
	}
	mutation := []string{"rules", "apply", "-action", "block", "-domain", "tracker.example"}
	if code, _, diag := call(mutation...); code != 2 || !strings.Contains(diag, "-approve") {
		t.Fatalf("exit = %d, want 2: %s", code, diag)
	}
	code, output, diag := call(append(mutation, "-approve")...)
	var rule forkbackend.Rule
	if code != 0 || json.Unmarshal([]byte(output), &rule) != nil || rule.ID == "" {
		t.Fatalf("apply = %d %s %s", code, output, diag)
	}
	if code, output, diag := call("rules", "preview", "-domain", "tracker.example"); code != 0 || !strings.Contains(output, `"action":"block"`) {
		t.Fatalf("preview = %d %s %s", code, output, diag)
	}
	if code, _, diag := call("rules", "rollback", "-id", rule.ID, "-approve"); code != 0 {
		t.Fatalf("rollback = %d %s", code, diag)
	}
	if code, output, diag := call("rules", "preview", "-domain", "tracker.example"); code != 0 || !strings.Contains(output, `"action":"allow"`) {
		t.Fatalf("preview after rollback = %d %s %s", code, output, diag)
	}
}
