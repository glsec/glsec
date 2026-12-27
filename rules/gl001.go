// Copyright The glsec Authors
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"slices"
	"strings"

	"github.com/glsec/glsec/internal/finding"
	"github.com/glsec/glsec/internal/parser"
	"gopkg.in/yaml.v3"
)

type gl001 struct {
	requireImageDigest bool
}

var GL001 = &gl001{}

func (r *gl001) ID() string { return "GL001" }

// SetRequireImageDigest enables the opt-in digest policy. The zero value keeps
// the default behavior, which accepts version tags.
func (r *gl001) SetRequireImageDigest(required bool) {
	r.requireImageDigest = required
}

// Check handles the single-document form, where spec: sits next to the jobs.
func (r *gl001) Check(doc *yaml.Node, file string) []finding.Finding {
	return r.CheckWithSpec(doc, doc, file)
}

// CheckWithSpec reads input declarations from spec and the images from doc.
func (r *gl001) CheckWithSpec(spec, doc *yaml.Node, file string) []finding.Finding {
	var findings []finding.Finding
	mapping := parser.Unwrap(doc)
	inputs := parser.FindKey(parser.Unwrap(spec), "spec")
	if inputs != nil {
		inputs = parser.FindKey(inputs, "inputs")
	}

	globalVars := parser.FindKey(mapping, "variables")
	workflow := parser.FindKey(mapping, "workflow")
	resolveGlobal := func(name string) []string {
		if input, ok := strings.CutPrefix(name, specInputPrefix); ok {
			return inputValues(inputs, input)
		}
		return append(ruleVarValues(workflow, name), varValues(globalVars, name)...)
	}

	findings = append(findings, r.checkImageNode(parser.FindKey(mapping, "image"), file, resolveGlobal)...)
	findings = append(findings, r.checkServicesNode(parser.FindKey(mapping, "services"), file, resolveGlobal)...)

	in := NewInheritance(doc)
	// default: image and services are expanded in each job that runs with
	// them, with that job's variables (#1647). Identical results at the
	// default: line are merged by finding.Dedupe.
	for _, key := range []string{"image", "services"} {
		check := r.checkImageNode
		if key == "services" {
			check = r.checkServicesNode
		}
		value, names, jobs := in.DefaultValueUsers(key)
		if value == nil {
			continue
		}
		if len(jobs) == 0 {
			findings = append(findings, check(value, file, resolveGlobal)...)
			continue
		}
		for i, job := range jobs {
			resolve := resolveGlobal
			if in.ExtendsResolved(job) {
				resolve = jobVarResolver(in, names[i].Value, withoutKey(in.Effective(job), "extends"), resolveGlobal)
			}
			for _, f := range check(value, file, resolve) {
				f.Job = names[i].Value
				findings = append(findings, f)
			}
		}
	}

	parser.EachJob(doc, func(name *yaml.Node, job *yaml.Node) {
		resolve := jobVarResolver(in, name.Value, job, resolveGlobal)
		for _, f := range r.checkImageNode(parser.FindKey(job, "image"), file, resolve) {
			f.Job = name.Value
			findings = append(findings, f)
		}
		for _, f := range r.checkServicesNode(parser.FindKey(job, "services"), file, resolve) {
			f.Job = name.Value
			findings = append(findings, f)
		}
	})

	return findings
}

// mutableTags is the set of well-known mutable image tags.
var mutableTags = map[string]bool{
	"latest":    true,
	"stable":    true,
	"edge":      true,
	"dev":       true,
	"main":      true,
	"master":    true,
	"nightly":   true,
	"rolling":   true,
	"canary":    true,
	"beta":      true,
	"alpha":     true,
	"lts":       true,
	"current":   true,
	"testing":   true,
	"oldstable": true,
}

// varResolver returns the values a variable defined in the file can take, or
// nil when the file does not define it.
type varResolver func(name string) []string

func (r *gl001) checkImageNode(node *yaml.Node, file string, resolve varResolver) []finding.Finding {
	if node == nil {
		return nil
	}
	ref, line, col := imageRef(node)
	if ref == "" {
		return nil
	}
	return r.checkRefResolved(ref, line, col, file, resolve)
}

func (r *gl001) checkServicesNode(node *yaml.Node, file string, resolve varResolver) []finding.Finding {
	if node == nil || node.Kind != yaml.SequenceNode {
		return nil
	}
	var findings []finding.Finding
	for _, item := range node.Content {
		ref, line, col := imageRef(item)
		if ref == "" {
			continue
		}
		findings = append(findings, r.checkRefResolved(ref, line, col, file, resolve)...)
	}
	return findings
}

// imageVarRe matches what GitLab replaces in an image reference: an input of
// the file or the job, ${NAME} or $NAME. $[[ inputs.x | function ]] changes the
// value, so it doesn't match and stays unknown.
var imageVarRe = mustCompilePrefiltered(`\$\[\[\s*inputs\.([A-Za-z0-9_-]+)\s*\]\]|\$\{\{\s*job\.inputs\.([A-Za-z0-9_-]+)\s*\}\}|\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)`)

// imageVarName returns the name to resolve for a match of imageVarRe.
func imageVarName(m []string) string {
	switch {
	case m[1] != "":
		return specInputPrefix + m[1]
	case m[2] != "":
		return jobInputPrefix + m[2]
	case m[3] != "":
		return m[3]
	}
	return m[4]
}

// maxRefForms limits the combinations of an image reference with several
// variables.
const maxRefForms = 64

// expandRef returns ref with each variable the file defines replaced by its
// values, every combination once. A variable it doesn't define stays in place,
// and so does a further one past maxRefForms. Nested references are not followed.
func expandRef(ref string, resolve varResolver) []string {
	forms := []string{ref}
	seen := map[string]bool{}
	for _, m := range imageVarRe.FindAllStringSubmatch(ref, -1) {
		name := imageVarName(m)
		if seen[name] {
			continue
		}
		seen[name] = true
		var values []string
		for _, v := range resolve(name) {
			if v != "" && !strings.Contains(v, "$") && !slices.Contains(values, v) {
				values = append(values, v)
			}
		}
		if len(values) == 0 || len(forms) > 1 && len(forms)*len(values) > maxRefForms {
			continue
		}
		var next []string
		for _, form := range forms {
			for _, v := range values {
				next = append(next, imageVarRe.ReplaceAllStringFunc(form, func(s string) string {
					if imageVarName(imageVarRe.FindStringSubmatch(s)) == name {
						return v
					}
					return s
				}))
			}
		}
		forms = next
	}
	return forms
}

// checkRefResolved checks ref, or, when it has variables the file defines,
// each reference they can make.
func (r *gl001) checkRefResolved(ref string, line, col int, file string, resolve varResolver) []finding.Finding {
	forms := expandRef(ref, resolve)
	if len(forms) == 1 && forms[0] == ref {
		return checkRef(ref, fmt.Sprintf("%q", ref), line, col, file, r.requireImageDigest)
	}
	var findings []finding.Finding
	seen := map[string]bool{}
	for _, v := range forms {
		if !seen[v] {
			seen[v] = true
			findings = append(findings, checkRef(v, fmt.Sprintf("%q (= %q)", ref, v), line, col, file, false)...)
		}
	}
	return findings
}

// jobVarResolver resolves a variable for a job: parallel:matrix values first,
// then the values its rules: entries set together with the job's own
// variables:, then the pipeline-level values (top-level variables: and
// workflow:rules). Pipeline-level values are not used for hidden jobs
// (templates whose users may override them), for jobs that inherit through
// extends: (not resolved by glsec), or when inherit:variables excludes the name.
func jobVarResolver(in *Inheritance, jobName string, job *yaml.Node, resolveGlobal varResolver) varResolver {
	jobVars := parser.FindKey(job, "variables")
	useGlobal := !strings.HasPrefix(jobName, ".") && parser.FindKey(job, "extends") == nil
	return func(name string) []string {
		if input, ok := strings.CutPrefix(name, jobInputPrefix); ok {
			return inputValues(parser.FindKey(job, "inputs"), input)
		}
		if strings.HasPrefix(name, specInputPrefix) {
			return resolveGlobal(name)
		}
		fallback := varValues(jobVars, name)
		if fallback == nil && useGlobal && in.Inherits(job, "variables", name) {
			fallback = resolveGlobal(name)
		}
		// A matching rule overrides the other values, so each value a rule
		// sets is one the job can run with.
		fallback = append(ruleVarValues(job, name), fallback...)
		matrix, complete := matrixValues(job, name)
		if matrix == nil {
			return fallback
		}
		if !complete {
			matrix = append(matrix, fallback...)
		}
		return matrix
	}
}

// Prefixes of the input names passed to a varResolver.
const (
	jobInputPrefix  = "job.inputs."
	specInputPrefix = "inputs."
)

// inputValues returns the values an input of an inputs: mapping can take
// without an override being rejected: its options:, or else its default.
func inputValues(inputs *yaml.Node, name string) []string {
	if inputs == nil {
		return nil
	}
	def := parser.FindKey(inputs, name)
	if def == nil || def.Kind != yaml.MappingNode {
		return nil
	}
	if opts := parser.FindKey(def, "options"); opts != nil && opts.Kind == yaml.SequenceNode {
		var values []string
		for _, o := range opts.Content {
			values = append(values, o.Value)
		}
		return values
	}
	if d := parser.FindKey(def, "default"); d != nil && d.Kind == yaml.ScalarNode {
		return []string{d.Value}
	}
	return nil
}

// varValues returns the value of name in a variables: mapping, accepting both
// the short form and the long form with value:.
func varValues(vars *yaml.Node, name string) []string {
	if vars == nil {
		return nil
	}
	v := parser.FindKey(vars, name)
	if v != nil && v.Kind == yaml.MappingNode {
		v = parser.FindKey(v, "value")
	}
	if v == nil || v.Kind != yaml.ScalarNode {
		return nil
	}
	return []string{v.Value}
}

// ruleVarValues returns the values the rules: entries of a job or of
// workflow: set for name.
func ruleVarValues(container *yaml.Node, name string) []string {
	if container == nil {
		return nil
	}
	var values []string
	eachRuleVariables(container, func(vars, _ *yaml.Node) {
		values = append(values, varValues(vars, name)...)
	})
	return values
}

// matrixValues collects every value name takes across the job's
// parallel:matrix entries. complete is false when some entry does not set
// name, so the job- or file-level value also applies to that entry.
func matrixValues(job *yaml.Node, name string) (values []string, complete bool) {
	par := parser.FindKey(job, "parallel")
	if par == nil || par.Kind != yaml.MappingNode {
		return nil, false
	}
	matrix := parser.FindKey(par, "matrix")
	if matrix == nil || matrix.Kind != yaml.SequenceNode {
		return nil, false
	}
	complete = true
	for _, entry := range matrix.Content {
		v := parser.FindKey(entry, name)
		switch {
		case v == nil:
			complete = false
		case v.Kind == yaml.ScalarNode:
			values = append(values, v.Value)
		case v.Kind == yaml.SequenceNode:
			for _, item := range v.Content {
				if item.Kind == yaml.ScalarNode {
					values = append(values, item.Value)
				}
			}
		}
	}
	return values, complete
}

// imageRef extracts the image reference and source location from a node.
// Handles both scalar ("node:latest") and mapping ({name: node:latest}) forms.
func imageRef(node *yaml.Node) (ref string, line, col int) {
	switch node.Kind {
	case yaml.ScalarNode:
		// image: null means no image of its own; default: applies (#1503).
		if isNullNode(node) {
			return "", 0, 0
		}
		return node.Value, node.Line, node.Column
	case yaml.MappingNode:
		_, val := parser.FindKeyNode(node, "name")
		if val != nil {
			return val.Value, val.Line, val.Column
		}
	}
	return "", 0, 0
}

// isVarRef reports whether ref is entirely a shell variable expression
// ($MY_IMAGE or ${MY_IMAGE}). Such refs cannot be statically analysed
// for tag presence and must not be flagged as "no tag".
func isVarRef(ref string) bool {
	if len(ref) == 0 || ref[0] != '$' {
		return false
	}
	rest := ref[1:]
	if len(rest) > 0 && rest[0] == '{' {
		rest = strings.TrimSuffix(rest, "}")
		rest = rest[1:]
	}
	for _, ch := range rest {
		if (ch < 'A' || ch > 'Z') && (ch < 'a' || ch > 'z') && (ch < '0' || ch > '9') && ch != '_' {
			return false
		}
	}
	return len(rest) > 0
}

// gitlabMacOSImage matches the VM images of GitLab-hosted macOS runners
// (macos-14-xcode-15). They are selected by name and cannot carry a tag.
var gitlabMacOSImage = mustCompilePrefiltered(`^macos-[0-9]+-xcode-[0-9]+$`)

// checkRef checks ref; label names the image in the message.
func checkRef(ref, label string, line, col int, file string, requireDigest bool) []finding.Finding {
	if strings.Contains(ref, "@sha256:") {
		return nil
	}
	// A Moa expression (${{ ... }}) is evaluated when the job runs.
	if isVarRef(ref) || gitlabMacOSImage.MatchString(ref) || strings.Contains(ref, "${{") {
		return nil
	}
	tag := imageTag(ref)
	if tag == "" {
		// A digest or tag that comes from a variable (name@${DIGEST},
		// ${PREFIX}${IMAGE}, img$TAG_SUFFIX) is unknown statically.
		if at := strings.Index(ref, "@"); at >= 0 && strings.Contains(ref[at:], "$") || strings.Contains(lastPathSegment(ref), "$") {
			return nil
		}
		return []finding.Finding{{
			RuleID:   "GL001",
			Severity: finding.Error,
			Message:  fmt.Sprintf("image %s has no tag — defaults to latest (mutable)", label),
			File:     file, Line: line, Col: col,
		}}
	}
	if requireDigest && !strings.Contains(ref, "$") {
		severity := finding.Warn
		if mutableTags[tag] {
			severity = finding.Error
		}
		return []finding.Finding{{
			RuleID: "GL001", Severity: severity,
			Message: fmt.Sprintf("image %s uses tag %q, which can be moved — require_image_digest is enabled; pin to image@sha256:…", label, tag),
			File:    file, Line: line, Col: col,
		}}
	}
	if mutableTags[tag] {
		return []finding.Finding{{
			RuleID:   "GL001",
			Severity: finding.Error,
			Message:  fmt.Sprintf("image %s uses mutable tag %q — pin to a specific version or digest", label, tag),
			File:     file, Line: line, Col: col,
		}}
	}
	if IsVersionlessImageTag(tag) {
		return []finding.Finding{{
			RuleID:   "GL001",
			Severity: finding.Warn,
			Message:  fmt.Sprintf("image %s uses tag %q, which names no version — it moves with every upstream release; pin a versioned variant (<version>-%s) or a digest", label, tag, tag),
			File:     file, Line: line, Col: col,
		}}
	}
	return nil
}

// IsVersionlessImageTag reports whether tag carries no version at all: a variant
// (dind, alpine, slim) or a release codename (bookworm, jammy) that upstream
// rebuilds in place, like latest. A tag containing a variable is left alone,
// since its value is unknown statically. GL001 and the inventory share this check.
func IsVersionlessImageTag(tag string) bool {
	return !strings.ContainsAny(tag, "0123456789$")
}

// lastPathSegment returns what follows the last / of an image reference.
func lastPathSegment(ref string) string {
	if i := strings.LastIndex(ref, "/"); i >= 0 {
		return ref[i+1:]
	}
	return ref
}

// imageTag extracts the tag from an image reference.
// Returns empty string if no tag is present (implying latest).
func imageTag(ref string) string {
	if i := strings.Index(ref, "@"); i >= 0 {
		return ""
	}
	last := ref
	if i := strings.LastIndex(ref, "/"); i >= 0 {
		last = ref[i+1:]
	}
	if i := strings.Index(last, ":"); i >= 0 {
		return last[i+1:]
	}
	return ""
}

// IsMutableImageTag reports whether tag is a well-known moving tag such as
// latest or stable. The pipeline inventory uses it to mark images (#830).
func IsMutableImageTag(tag string) bool { return mutableTags[tag] }

// withoutKey returns a shallow copy of the mapping n without key, or n itself
// when it has no such key.
func withoutKey(n *yaml.Node, key string) *yaml.Node {
	if n == nil || parser.FindKey(n, key) == nil {
		return n
	}
	out := *n
	out.Content = nil
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value != key {
			out.Content = append(out.Content, n.Content[i], n.Content[i+1])
		}
	}
	return &out
}
