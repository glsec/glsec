// Copyright The glsec Authors
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"

	"github.com/glsec/glsec/internal/finding"
	"gopkg.in/yaml.v3"
)

type gl036 struct{}

var GL036 = &gl036{}

func (r *gl036) ID() string { return "GL036" }

// connStringRe matches a URL with embedded userinfo where the password does not start with $.
// Handles both "user:pass@" and ":pass@" (empty username, common in Redis URLs).
var connStringRe = mustCompilePrefiltered(
	`[a-zA-Z][a-zA-Z0-9+\-.]*://[^\s@/]*:[^$\s@/][^\s@/]*@`,
)

func (r *gl036) Check(doc *yaml.Node, file string) []finding.Finding {
	var findings []finding.Finding
	aliases, _ := jobServiceAliases(doc, NewInheritance(doc))
	// Variables outside a job reach every job, so a URL there may name the
	// service container of any of them.
	anyJob := map[string]bool{}
	for _, hosts := range aliases {
		for h := range hosts {
			anyJob[h] = true
		}
	}
	eachVariablesBlock(doc, func(vars *yaml.Node, job string, _ *yaml.Node) {
		hosts := anyJob
		if job != "" {
			hosts = aliases[job]
		}
		findings = append(findings, checkConnStringVars(vars, file, job, hosts)...)
	})

	return findings
}

func checkConnStringVars(node *yaml.Node, file, job string, serviceHosts map[string]bool) []finding.Finding {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	var findings []finding.Finding
	for i := 0; i+1 < len(node.Content); i += 2 {
		keyNode := node.Content[i]
		valNode := node.Content[i+1]

		scalar := resolveScalar(valNode)
		if scalar == nil {
			continue
		}
		// A literal credential in a query parameter is a generated secret
		// (#1603), so it outranks the userinfo check on the same value.
		if param, _, ok := queryCredential(scalar.Value, serviceHosts); ok {
			findings = append(findings, finding.Finding{
				RuleID:   "GL036",
				Severity: finding.Error,
				Job:      job,
				Message: fmt.Sprintf(
					"variable %q contains a URL with a hardcoded credential in the query parameter %q — anyone who can read the repository can use it; store it in a masked CI/CD variable and reference it: e.g. ?%s=${API_TOKEN}",
					keyNode.Value, param, param,
				),
				File: file,
				Line: keyNode.Line,
				Col:  keyNode.Column,
			})
			continue
		}
		if !connStringRe.MatchString(scalar.Value) {
			continue
		}

		findings = append(findings, finding.Finding{
			RuleID:   "GL036",
			Severity: finding.Warn,
			Job:      job,
			Message: fmt.Sprintf(
				"variable %q contains a connection string with embedded credentials — store the password in a masked CI variable and reference it: e.g. scheme://user:${PASSWORD}@host",
				keyNode.Value,
			),
			File: file,
			Line: keyNode.Line,
			Col:  keyNode.Column,
		})
	}
	return findings
}
