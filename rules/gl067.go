// Copyright The glsec Authors
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"strings"

	"github.com/glsec/glsec/internal/finding"
	"github.com/glsec/glsec/internal/parser"
	"gopkg.in/yaml.v3"
)

type gl067 struct{}

var GL067 = &gl067{}

func (r *gl067) ID() string { return "GL067" }

// officialAnalyzerRegistry is the host that GitLab's managed security templates
// pull their analyzer images from by default (via SECURE_ANALYZERS_PREFIX, which
// defaults to $CI_TEMPLATE_REGISTRY_HOST/security-products).
const officialAnalyzerRegistry = "registry.gitlab.com"

// analyzerImageVars are managed-scan controls that hold a full analyzer image
// reference. Repointing any of them off the official registry substitutes the
// scanner the same way SECURE_ANALYZERS_PREFIX does.
var analyzerImageVars = map[string]bool{
	"SAST_ANALYZER_IMAGE":    true,
	"DS_ANALYZER_IMAGE":      true,
	"CS_ANALYZER_IMAGE":      true,
	"SECRETS_ANALYZER_IMAGE": true,
	"GSS_ANALYZER_IMAGE":     true,
	"CS_SCANNER_IMAGE":       true,
}

// dsImageInputs are the image inputs of the dependency scanning v2 template
// and component: the analyzer prefix and the images of the resolution jobs
// whose output the analyzer scans.
var dsImageInputs = []string{"analyzer_image_prefix", "maven_resolution_image", "python_resolution_image", "gradle_resolution_image"}

// analyzerImageTemplateInputs maps a GitLab template that takes its analyzer
// images as spec:inputs to those inputs.
var analyzerImageTemplateInputs = map[string][]string{
	"Jobs/Dependency-Scanning.v2.gitlab-ci.yml": dsImageInputs,
}

// analyzerImageComponentInputs maps GitLab's own security components, by
// their path under the instance, to their analyzer image inputs.
var analyzerImageComponentInputs = map[string][]string{
	"components/secret-detection/secret-detection":     {"image_prefix"},
	"components/sast/sast":                             {"image_prefix"},
	"components/sast/iac-sast":                         {"image_prefix"},
	"components/container-scanning/container-scanning": {"analyzer_image"},
	"components/dependency-scanning/main":              dsImageInputs,
}

func (r *gl067) Check(doc *yaml.Node, file string) []finding.Finding {
	var findings []finding.Finding
	eachVariablesBlock(doc, func(vars *yaml.Node, job string, _ *yaml.Node) {
		for _, f := range r.checkVariables(vars, file) {
			f.Job = job
			findings = append(findings, f)
		}
	})
	eachIncludeItem(doc, func(item *yaml.Node, job string) {
		for _, f := range r.checkInputs(item, file) {
			f.Job = job
			findings = append(findings, f)
		}
	})
	return findings
}

// checkInputs reports an analyzer image input of a GitLab security template
// or component include that points off the official registry (#1636).
func (r *gl067) checkInputs(item *yaml.Node, file string) []finding.Finding {
	if item.Kind != yaml.MappingNode {
		return nil
	}
	inputs := parser.FindKey(item, "inputs")
	if inputs == nil || inputs.Kind != yaml.MappingNode {
		return nil
	}
	var names []string
	var source string
	if t := parser.FindKey(item, "template"); t != nil && t.Kind == yaml.ScalarNode {
		name := strings.TrimPrefix(strings.TrimSpace(t.Value), "/")
		names, source = analyzerImageTemplateInputs[name], "template "+name
	} else if c := parser.FindKey(item, "component"); c != nil && c.Kind == yaml.ScalarNode {
		if path, ok := gitlabComponentPath(c.Value); ok {
			names, source = analyzerImageComponentInputs[path], "component "+path
		}
	}
	var findings []finding.Finding
	for _, name := range names {
		v := parser.FindKey(inputs, name)
		if v == nil || v.Kind != yaml.ScalarNode {
			continue
		}
		host, off := analyzerOffOfficialRegistry(v.Value)
		if !off {
			continue
		}
		findings = append(findings, finding.Finding{
			RuleID:   "GL067",
			Severity: finding.Warn,
			Message:  fmt.Sprintf("input %s of the %s points the managed-scan analyzer image at registry %q instead of the default %s — the scan job would run an unverified image", name, source, host, officialAnalyzerRegistry),
			File:     file,
			Line:     v.Line,
			Col:      v.Column,
		})
	}
	return findings
}

// gitlabComponentPath returns the path of a component include without its
// host and version, when the host is gitlab.com or the pipeline's own
// instance. A component of the same name on another host is not GitLab's.
func gitlabComponentPath(ref string) (string, bool) {
	ref = strings.TrimSpace(ref)
	if at := strings.LastIndex(ref, "@"); at >= 0 {
		ref = ref[:at]
	}
	host, path, ok := strings.Cut(ref, "/")
	if !ok {
		return "", false
	}
	switch strings.ToLower(host) {
	case "gitlab.com", "$ci_server_fqdn", "${ci_server_fqdn}", "$ci_server_host", "${ci_server_host}":
		return path, true
	}
	return "", false
}

func (r *gl067) checkVariables(node *yaml.Node, file string) []finding.Finding {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	var findings []finding.Finding
	for i := 0; i+1 < len(node.Content); i += 2 {
		key := node.Content[i].Value
		isPrefix := key == "SECURE_ANALYZERS_PREFIX"
		if !isPrefix && !analyzerImageVars[key] {
			continue
		}

		scalar := analyzerScalar(node.Content[i+1])
		if scalar == nil {
			continue
		}
		host, off := analyzerOffOfficialRegistry(scalar.Value)
		if !off {
			continue
		}

		var msg string
		if isPrefix {
			msg = fmt.Sprintf("SECURE_ANALYZERS_PREFIX repoints managed-scan analyzers to registry %q instead of the default %s — every security-scan job would run an analyzer image from an unverified registry", host, officialAnalyzerRegistry)
		} else {
			msg = fmt.Sprintf("%s points the managed-scan analyzer image at registry %q instead of the default %s — the scan job would run an unverified analyzer image", key, host, officialAnalyzerRegistry)
		}

		findings = append(findings, finding.Finding{
			RuleID:   "GL067",
			Severity: finding.Warn,
			Message:  msg,
			File:     file,
			Line:     scalar.Line,
			Col:      scalar.Column,
		})
	}
	return findings
}

// analyzerScalar returns the scalar value node of a variable entry, unwrapping
// the extended form ({value: ..., description: ...}).
func analyzerScalar(val *yaml.Node) *yaml.Node {
	switch val.Kind {
	case yaml.ScalarNode:
		return val
	case yaml.MappingNode:
		if v := parser.FindKey(val, "value"); v != nil && v.Kind == yaml.ScalarNode {
			return v
		}
	}
	return nil
}

// analyzerOffOfficialRegistry reports the registry host of an analyzer prefix or
// image reference and whether it differs from the official GitLab registry. A
// host built from a variable expansion ($CI_TEMPLATE_REGISTRY_HOST/...) is not
// statically resolvable and is treated as default-equivalent.
func analyzerOffOfficialRegistry(ref string) (host string, off bool) {
	s := strings.TrimSpace(ref)
	if s == "" {
		return "", false
	}
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	first := s
	if i := strings.Index(s, "/"); i >= 0 {
		first = s[:i]
	}
	if first == "" || strings.Contains(first, "$") {
		return "", false
	}
	host = strings.ToLower(first)
	return host, host != officialAnalyzerRegistry
}
