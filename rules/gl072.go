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

type gl072 struct{}

var GL072 = &gl072{}

func (r *gl072) ID() string { return "GL072" }

// refVarRe matches a CI/CD variable reference ($VAR or ${VAR}) inside a ref.
var refVarRe = mustCompilePrefiltered(`\$\{?[A-Za-z_]`)

// gl072TagRe matches a version-like tag: v1.2.3, 1.2, v2, 2024.11.05,
// v1.2.3-rc.1. GitLab looks the ref up by branch or tag name, so a tag is
// the only name that doesn't move with new commits; any other name is taken
// for a branch (#1638).
var gl072TagRe = mustCompilePrefiltered(`^v?[0-9]+(?:\.[0-9]+)*(?:[-+][0-9A-Za-z.]+)?$`)

// gl072ArtifactURLRe matches a download of the latest successful job's
// artifacts on a ref, through the API (/projects/<id>/jobs/artifacts/<ref>/…)
// or the web route (<project>/-/jobs/artifacts/<ref>/…). Group 1 is the API
// project, group 2 the web project URL, group 3 the ref.
var gl072ArtifactURLRe = mustCompilePrefiltered(`(?:/projects/([^/\s"']+)|([^\s"'=(]*)/-)/jobs/artifacts/([^\s"'?]+?)/(?:download|raw)(?:[/?"'\s]|$)`)

// gl072FetchRe matches a command that fetches a URL.
var gl072FetchRe = mustCompilePrefiltered(`(?i)(?:^|[\s;&|(])(?:curl|wget|invoke-webrequest|invoke-restmethod|iwr|irm)(?:\s|$)`)

// gl072OwnRefVars hold the ref of the running pipeline. A job that fetches
// its own project's artifacts on its own ref reads what its pipeline built.
var gl072OwnRefVars = map[string]bool{
	"CI_COMMIT_TAG":      true,
	"CI_COMMIT_REF_NAME": true,
	"CI_COMMIT_BRANCH":   true,
	"CI_COMMIT_SHA":      true,
	"CI_COMMIT_REF_SLUG": true,
}

type gl072Ref int

const (
	gl072Tag gl072Ref = iota
	gl072Variable
	gl072SHA
	gl072Branch
	gl072Input
)

func classifyGL072Ref(ref string) gl072Ref {
	switch {
	case strings.Contains(ref, "$[["):
		return gl072Input
	case refVarRe.MatchString(ref):
		return gl072Variable
	case fullSHARe.MatchString(ref) || isShortSHA(ref):
		return gl072SHA
	case gl072TagRe.MatchString(ref):
		return gl072Tag
	}
	return gl072Branch
}

func (r *gl072) Check(doc *yaml.Node, file string) []finding.Finding {
	var findings []finding.Finding
	in := NewInheritance(doc)
	seen := map[*yaml.Node]bool{}

	parser.EachJob(doc, func(name *yaml.Node, job *yaml.Node) {
		if needs := parser.FindKey(job, "needs"); needs != nil && needs.Kind == yaml.SequenceNode {
			for _, item := range needs.Content {
				if f := checkNeedsProject(item, file); f != nil {
					f.Job = name.Value
					findings = append(findings, *f)
				}
			}
		}
		for _, item := range CollectJobScriptLines(in.WithDefaultScripts(job, job)) {
			if seen[item] {
				continue
			}
			seen[item] = true
			for _, l := range logicalLines(item.Value) {
				if f := checkArtifactFetch(l.text, file); f != nil {
					f.Job = name.Value
					f.Line, f.Col = parser.ScalarContentLine(item, l.line), item.Column
					findings = append(findings, *f)
				}
			}
		}
	})

	return findings
}

func checkNeedsProject(item *yaml.Node, file string) *finding.Finding {
	if item.Kind != yaml.MappingNode {
		return nil
	}
	project := parser.FindKey(item, "project")
	if project == nil || project.Kind != yaml.ScalarNode {
		return nil // plain needs: or needs:pipeline: — out of scope
	}
	if artifactsDisabled(item) {
		return nil // neither files nor dotenv variables are downloaded
	}
	refNode := parser.FindKey(item, "ref")
	if refNode == nil || refNode.Kind != yaml.ScalarNode {
		return nil
	}
	at := func(n *yaml.Node, msg string) *finding.Finding {
		return &finding.Finding{RuleID: "GL072", Severity: finding.Warn, Message: msg, File: file, Line: n.Line, Col: n.Column}
	}
	const consumed = "the downloaded files and dotenv variables, which override the job's own variables:"
	switch classifyGL072Ref(refNode.Value) {
	case gl072Input:
		return nil // set by the includer; not known in this file
	case gl072Variable:
		return at(refNode, fmt.Sprintf("cross-project artifact download from %q uses a variable ref %q — the artifact source is chosen at pipeline time, and it supplies %s; pin ref: to a release tag", project.Value, refNode.Value, consumed))
	case gl072SHA:
		return at(refNode, fmt.Sprintf("cross-project artifact download from %q uses ref %q, which looks like a commit SHA — needs:project looks the ref up by branch or tag name, so no commit matches, and a branch pushed under that name would supply %s; pin ref: to a release tag", project.Value, refNode.Value, consumed))
	case gl072Branch:
		return at(refNode, fmt.Sprintf("cross-project artifact download from %q uses branch %q — anyone who can push to that branch controls %s; pin ref: to a release tag", project.Value, refNode.Value, consumed))
	}
	// A tag pins the ref, but a variable project: or job: still picks the
	// source at pipeline time. GitLab's predefined CI_ variables describe the
	// pipeline itself and are not chosen by whoever runs it.
	for _, key := range []string{"project", "job"} {
		n := parser.FindKey(item, key)
		if n == nil || n.Kind != yaml.ScalarNode {
			continue
		}
		for _, m := range gl021VarRefRe.FindAllStringSubmatch(n.Value, -1) {
			if !strings.HasPrefix(m[1], "CI_") {
				return at(n, fmt.Sprintf("cross-project artifact download names its %s with a variable %q — the artifact source is chosen at pipeline time, and it supplies %s; name the %s literally", key, n.Value, consumed, key))
			}
		}
	}
	return nil
}

// checkArtifactFetch reports a script line that fetches the artifacts of the
// latest successful job on a ref through the job artifacts API or the web
// route: the same lookup as needs:project, available on every tier (#1638).
func checkArtifactFetch(line, file string) *finding.Finding {
	if !strings.Contains(line, "/jobs/artifacts/") {
		return nil
	}
	trimmed := strings.TrimSpace(line)
	if strings.HasPrefix(trimmed, "#") || !gl072FetchRe.MatchString(line) {
		return nil
	}
	// A release asset link only points at the artifacts; nothing is fetched.
	lower := strings.ToLower(line)
	if strings.Contains(lower, "release-cli") || strings.Contains(lower, "/releases") || strings.Contains(lower, "assets-link") {
		return nil
	}
	m := gl072ArtifactURLRe.FindStringSubmatch(line)
	if m == nil {
		return nil
	}
	ref := m[3]
	if u, err := url.PathUnescape(ref); err == nil {
		ref = u
	}
	kind := classifyGL072Ref(ref)
	if kind == gl072Tag || kind == gl072Input {
		return nil
	}
	f := &finding.Finding{RuleID: "GL072", Severity: finding.Warn, File: file}
	if gl072SameProject(m[1], m[2]) {
		if kind == gl072Variable && gl072OwnRefVars[strings.Trim(ref, "${}")] {
			return nil
		}
		f.Severity = finding.Info
		f.Message = fmt.Sprintf("script downloads this project's artifacts from ref %q, not the pipeline's own ref — they come from the latest successful job on that ref, built by whatever was pushed there last; make sure only trusted pushes reach it", ref)
		return f
	}
	project := m[1]
	if project == "" {
		project = m[2]
	}
	switch kind {
	case gl072Variable:
		f.Message = fmt.Sprintf("script downloads artifacts of %q from a variable ref %q through the job artifacts API — the artifact source is chosen at pipeline time; download from a release tag", project, ref)
	case gl072SHA:
		f.Message = fmt.Sprintf("script downloads artifacts of %q from ref %q, which looks like a commit SHA — the job artifacts API takes a branch or tag name, so no commit matches, and a branch pushed under that name would supply the artifacts; download from a release tag", project, ref)
	default:
		f.Message = fmt.Sprintf("script downloads artifacts of %q from branch %q through the job artifacts API — anyone who can push to that branch controls what this job unpacks and runs; download from a release tag", project, ref)
	}
	return f
}

// gl072SameProject reports an artifact URL that names the running project.
func gl072SameProject(apiProject, webProject string) bool {
	if apiProject != "" {
		switch strings.Trim(apiProject, "${}") {
		case "CI_PROJECT_ID", "CI_PROJECT_PATH":
			return true
		}
		return false
	}
	for _, suffix := range []string{"$CI_PROJECT_URL", "${CI_PROJECT_URL}", "$CI_PROJECT_PATH", "${CI_PROJECT_PATH}", "$CI_PROJECT_NAMESPACE/$CI_PROJECT_NAME", "${CI_PROJECT_NAMESPACE}/${CI_PROJECT_NAME}"} {
		if strings.HasSuffix(webProject, suffix) {
			return true
		}
	}
	return false
}

// artifactsDisabled reports whether the needs entry explicitly sets
// artifacts: false. Absent defaults to true (artifacts are downloaded).
func artifactsDisabled(item *yaml.Node) bool {
	a := parser.FindKey(item, "artifacts")
	return parser.IsFalse(a)
}
