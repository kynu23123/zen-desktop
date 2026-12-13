package forkbackend

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type LocalModel interface {
	Summarize(context.Context, string) (string, error)
}

type LlamaCLI struct{ Runtime, Model string }

type Explanation struct {
	Mode         string   `json:"mode"`
	Decision     Decision `json:"decision"`
	Explanation  string   `json:"explanation"`
	ModelSummary string   `json:"unverified_model_summary,omitempty"`
	ModelStatus  string   `json:"model_status,omitempty"`
}

func Assistant(ctx context.Context, domain, app string, decision Decision, model LocalModel) Explanation {
	result := Explanation{Mode: "deterministic_offline", Decision: decision, Explanation: Explain(domain, app, decision)}
	if model == nil {
		return result
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	summary, err := model.Summarize(ctx, result.Explanation)
	if err != nil || strings.TrimSpace(summary) == "" || len(summary) > 4096 {
		result.ModelStatus = "offline runtime unavailable or unusable; deterministic explanation retained"
		return result
	}
	result.Mode = "deterministic_with_optional_local_summary"
	result.ModelSummary = summary
	return result
}

func (m LlamaCLI) Summarize(ctx context.Context, evidence string) (string, error) {
	name := strings.ToLower(filepath.Base(m.Runtime))
	if (name != "llama-cli" && name != "llama-cli.exe") || strings.ToLower(filepath.Ext(m.Model)) != ".gguf" {
		return "", errors.New("provide llama-cli and an existing GGUF model")
	}
	for _, path := range []string{m.Runtime, m.Model} {
		if !filepath.IsAbs(path) || (strings.HasPrefix(path, `\\`) || strings.HasPrefix(path, "//")) {
			return "", errors.New("runtime and model must be absolute local paths")
		}
		st, err := os.Stat(path)
		if err != nil || !st.Mode().IsRegular() {
			return "", errors.New("runtime and model must be existing regular files")
		}
	}
	cmd := exec.CommandContext(ctx, m.Runtime, "--offline", "-m", m.Model, "-p",
		"Briefly restate the policy decision. Do not recommend changes. Evidence: "+evidence,
		"-n", "96", "--single-turn", "--simple-io", "--no-display-prompt")
	// The runtime must not inherit remote model/server options or authentication variables.
	for _, name := range []string{"SystemRoot", "WINDIR", "TEMP", "TMP", "TMPDIR", "LANG"} {
		if v, ok := os.LookupEnv(name); ok {
			cmd.Env = append(cmd.Env, name+"="+v)
		}
	}
	if cmd.Env == nil {
		cmd.Env = []string{}
	}
	cmd.WaitDelay = time.Second
	var stdout boundedOutput
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		return "", err
	}
	return strings.TrimSpace(stdout.String()), nil
}

type boundedOutput struct{ bytes.Buffer }

func (b *boundedOutput) Write(p []byte) (int, error) {
	if b.Len()+len(p) > 4096 {
		return 0, errors.New("model output exceeded limit")
	}
	return b.Buffer.Write(p)
}
