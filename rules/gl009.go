// Copyright The glsec Authors
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/glsec/glsec/internal/finding"
	"github.com/glsec/glsec/internal/parser"
	"gopkg.in/yaml.v3"
)

type gl009 struct{}

var GL009 = &gl009{}

func (r *gl009) ID() string { return "GL009" }

func (r *gl009) Check(doc *yaml.Node, file string) []finding.Finding {
	var findings []finding.Finding

	in := NewInheritance(doc)
	parser.EachJob(doc, func(name *yaml.Node, job *yaml.Node) {
		idTokens, fromDefault := in.idTokens(job)
		if idTokens == nil {
			return
		}
		// A hidden job never runs, so a token it only inherits from
		// default: is reported on each real job instead.
		if fromDefault && strings.HasPrefix(name.Value, ".") {
			return
		}
		// Each key is a token name, each value is a mapping with an aud: key.
		for i := 0; i+1 < len(idTokens.Content); i += 2 {
			tokenDef := idTokens.Content[i+1]
			if tokenDef.Kind != yaml.MappingNode {
				continue
			}
			audNode := parser.FindKey(tokenDef, "aud")
			if audNode == nil || isTokenExchange(tokenDef) {
				continue
			}
			for _, f := range checkAudNode(audNode, file, fromDefault) {
				f.Job = name.Value
				if fromDefault {
					// Report at the job, not the shared default: line, so
					// each inheriting job gets its own finding that can be
					// suppressed on its own (#1637).
					f.Line, f.Col = name.Line, name.Column
				}
				findings = append(findings, f)
			}
		}
	})

	return findings
}

// isTokenExchange reports whether the token sets target_audience (GitLab
// 19.7+). GitLab then requires aud to be its own token exchange endpoint and
// target_audience scopes the exchanged credential, so there is no external
// relying party that could accept the token from another project.
func isTokenExchange(tokenDef *yaml.Node) bool {
	ta := parser.FindKey(tokenDef, "target_audience")
	return ta != nil && ta.Kind == yaml.ScalarNode && ta.Value != ""
}

func checkAudNode(node *yaml.Node, file string, fromDefault bool) []finding.Finding {
	switch node.Kind {
	case yaml.ScalarNode:
		if isOverbroad(node.Value) {
			return []finding.Finding{overbroad(node.Value, node.Line, node.Column, file, fromDefault)}
		}
	case yaml.SequenceNode:
		var findings []finding.Finding
		for _, item := range node.Content {
			if item.Kind == yaml.ScalarNode && isOverbroad(item.Value) {
				findings = append(findings, overbroad(item.Value, item.Line, item.Column, file, fromDefault))
			}
		}
		return findings
	}
	return nil
}

// isOverbroad returns true when the audience is a GitLab instance root URL.
// Such an audience accepts OIDC tokens from any project on that instance,
// rather than being scoped to a specific cloud service.
//
// The host must *be* a GitLab instance — its first DNS label is "gitlab"
// (gitlab.com, gitlab.example.com). A service that merely lives on a gitlab.*
// domain (vault.gitlab.net, registry.gitlab.com) is a legitimate, scoped
// audience and is not flagged.
func isOverbroad(aud string) bool {
	u, err := url.Parse(aud)
	if err != nil || u.Hostname() == "" {
		return false
	}
	labels := strings.Split(strings.ToLower(u.Hostname()), ".")
	return len(labels) >= 2 && labels[0] == "gitlab"
}

func overbroad(aud string, line, col int, file string, fromDefault bool) finding.Finding {
	source := ""
	if fromDefault {
		source = ", inherited from default:,"
	}
	return finding.Finding{
		RuleID:   "GL009",
		Severity: finding.Warn,
		Message: fmt.Sprintf(
			"id_token audience %q%s is a GitLab instance URL — use a service-specific audience (e.g. https://sts.amazonaws.com) to limit token acceptance to the intended cloud service",
			aud, source,
		),
		File: file,
		Line: line,
		Col:  col,
	}
}
