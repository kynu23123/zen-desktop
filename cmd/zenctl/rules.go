package main

import (
	"context"
	"strings"
	"time"

	"github.com/irbis-sh/zen-desktop/internal/forkbackend"
)

func (c cli) rules(ctx context.Context, args []string, group, action string, now time.Time) error {
	flags := options()
	domain, app, verb, id, fixture := new(string), new(string), new(string), new(string), new(string)
	approve, subdomains := new(bool), new(bool)
	if action == "apply" || action == "rollback" {
		flags.BoolVar(approve, "approve", false, "approve this change")
	}
	switch {
	case action == "rollback" || group == "repair" && action == "apply":
		flags.StringVar(id, "id", "", "rule or repair ID")
	case action != "list":
		flags.StringVar(domain, "domain", "", "destination domain")
		flags.StringVar(app, "app", "", "app identity for simulation")
	}
	if group == "rules" && (action == "apply" || action == "preview") {
		flags.StringVar(verb, "action", "", "allow or block")
		flags.BoolVar(subdomains, "subdomains", false, "include subdomains")
		if action == "preview" {
			flags.StringVar(fixture, "events", "", "simulate over local sanitized metadata")
		}
	}
	runtimePath, modelPath := new(string), new(string)
	if group == "assistant" {
		flags.StringVar(runtimePath, "local-runtime", "", "absolute path to installed llama-cli")
		flags.StringVar(modelPath, "local-model", "", "absolute path to an existing local GGUF model")
		flags.BoolVar(approve, "approve", false, "consent to run this local model once")
	}
	if err := parse(flags, args); err != nil {
		return err
	}
	if (action == "apply" || action == "rollback") && !*approve {
		return usageError("this change requires -approve")
	}
	switch group + " " + action {
	case "rules apply":
		rule, err := forkbackend.NewRule(*verb, *domain, *app, *subdomains)
		if err != nil {
			return usageError(err.Error())
		}
		err = c.state.Update(now, func(s *forkbackend.State) error { rule, err = s.AddRule(rule); return err })
		if err != nil {
			return err
		}
		return c.emit(rule)
	case "rules rollback":
		if *id == "" {
			return usageError("missing rule or repair ID")
		}
		if err := c.state.Update(now, func(s *forkbackend.State) error { return s.Rollback(*id) }); err != nil {
			return err
		}
		return c.emit(map[string]string{"rolled_back": *id})
	case "repair scan":
		if *domain == "" {
			if *app != "" {
				return usageError("an app requires a destination domain")
			}
			var proposals []forkbackend.Repair
			if err := c.state.Update(now, func(s *forkbackend.State) error {
				proposals = s.ScanRecentRepairs(now)
				return nil
			}); err != nil {
				return err
			}
			return c.emit(proposals)
		}
		var result forkbackend.Repair
		err := c.state.Update(now, func(s *forkbackend.State) error {
			var err error
			result, err = s.ScanRepair(*domain, *app, now)
			return err
		})
		if err != nil {
			return err
		}
		return c.emit(result)
	case "repair apply":
		if *id == "" {
			return usageError("missing repair ID")
		}
		var result forkbackend.Repair
		err := c.state.Update(now, func(s *forkbackend.State) error {
			var err error
			result, err = s.ApproveRepair(*id, now)
			return err
		})
		if err != nil {
			return err
		}
		return c.emit(result)
	}
	state, err := c.state.Read(now)
	if err != nil {
		return err
	}
	if action == "list" {
		if group == "repair" {
			if state.Repairs == nil {
				state.Repairs = []forkbackend.Repair{}
			}
			return c.emit(state.Repairs)
		}
		if state.Rules == nil {
			state.Rules = []forkbackend.Rule{}
		}
		return c.emit(state.Rules)
	}
	if *verb == "" && *subdomains {
		return usageError("subdomains requires a proposed action")
	}
	candidateAction := *verb
	if candidateAction == "" {
		candidateAction = "allow"
	}
	proposed, err := forkbackend.NewRule(candidateAction, *domain, *app, *subdomains)
	if err != nil {
		return usageError(err.Error())
	}
	before := state.Decide(proposed.Domain, proposed.App, now)
	if group == "assistant" {
		var model forkbackend.LocalModel
		if *runtimePath != "" || *modelPath != "" || *approve {
			if *runtimePath == "" || *modelPath == "" || !*approve {
				return usageError("local model use requires -local-runtime, -local-model and -approve")
			}
			model = forkbackend.LlamaCLI{Runtime: *runtimePath, Model: *modelPath}
		}
		return c.emit(forkbackend.Assistant(ctx, proposed.Domain, proposed.App, before, model))
	}
	after := state
	if *verb != "" {
		proposed.ID = "preview"
		after.Rules = append(append([]forkbackend.Rule(nil), state.Rules...), proposed)
	}
	result := map[string]any{"before": before, "after": after.Decide(proposed.Domain, proposed.App, now),
		"coverage": "the Windows proxy enforces app rules when it identifies the local connection owner; DNS and companion lookups use domain rules"}
	if *verb != "" || *fixture != "" {
		rows, source := state.Events, "retained_local_observations"
		if *fixture != "" {
			rows, source = nil, "caller_supplied_metadata"
			if err := readOptional(*fixture, &rows); err != nil {
				return err
			}
		}
		changed := 0
		for _, e := range rows {
			target, err := forkbackend.NewRule("allow", e.Domain, strings.ToLower(e.App), false)
			if err != nil {
				return usageError("invalid app or domain in simulation input")
			}
			if state.Decide(target.Domain, target.App, now).Action != after.Decide(target.Domain, target.App, now).Action {
				changed++
			}
		}
		result["simulation"] = map[string]any{"source": source, "observations": len(rows), "changed_actions": changed}
	}
	return c.emit(result)
}
