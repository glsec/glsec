// Copyright The glsec Authors
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"strings"

	"github.com/glsec/glsec/internal/finding"
	"github.com/glsec/glsec/internal/parser"
	"gopkg.in/yaml.v3"
)

type gl045 struct{}

var GL045 = &gl045{}

func (r *gl045) ID() string { return "GL045" }

// releasePushRe matches script lines that push artifacts to a registry or package index.
var releasePushRe = mustCompilePrefiltered(
	`\b(?:docker|podman|nerdctl)\s+(?:image\s+)?push\b|\bbuildah\s+push\b|\b` + buildPushPattern + `|\b` + skopeoPushPattern +
		`|\bcrane\s+push\b` +
		`|\bhelm\s+push\b` +
		`|\btwine\s+upload\b` +
		`|\bcargo\s+publish\b` +
		`|\bnpm\s+publish\b` +
		`|\bgoreleaser\s+release\b`,
)

// ephemeralTagRe marks a push whose target is not a consumer release: a
// per-merge-request preview (an `mr-` tag or a merge-request variable) or a
// moving branch-slug tag. A consumer release is tied to a tag/version, so
// nobody downstream verifies a signature on these (#1100).
var ephemeralTagRe = mustCompilePrefiltered(
	`(?i)mr-\$?\{?CI_MERGE_REQUEST|[:=]\s*mr-|\bCI_MERGE_REQUEST_IID\b|\bCI_MERGE_REQUEST_REF_PATH\b` +
		`|:\$\{?CI_COMMIT_REF_SLUG\}?|:\$\{?CI_COMMIT_REF_NAME\}?` +
		`|--tag[= ]\$?\{?CI_COMMIT_REF_SLUG\}?`,
)

// gl045DeployRe matches a command that deploys an artifact — runs it on
// infrastructure — rather than publishing it for consumers to download. A job
// that pushes an image and then brings it up (docker compose up, kubectl apply,
// helm upgrade) is a deployment, not a signable consumer release: nobody
// downstream verifies a signature on it (#1376).
var gl045DeployRe = mustCompilePrefiltered(
	`\bdocker(?:\s+compose|-compose)\b[^|;&\n]*\bup\b` +
		`|\bdocker\s+stack\s+deploy\b` +
		`|\bdocker\s+service\s+(?:create|update)\b` +
		`|\bkubectl\s+(?:apply|rollout)\b` +
		`|\bhelm\s+(?:upgrade|install)\b` +
		`|\bnomad\s+(?:job\s+)?run\b`,
)

// internalRegistryLatestRe matches a push of the moving :latest tag to the
// project's own CI registry ($CI_REGISTRY_IMAGE / $CI_REGISTRY) — an internal
// CI image, not a pinned consumer release (#1376, alongside the per-branch and
// per-MR carve-outs of #1100). A versioned own-registry push
// ($CI_REGISTRY_IMAGE:$CI_COMMIT_TAG) is still a release and is not matched.
var internalRegistryLatestRe = mustCompilePrefiltered(`(?i)(?:CI_REGISTRY_IMAGE|CI_REGISTRY)\b[^|;&]*:latest\b`)

// mrScopedEnv reports an environment: scoped to a merge request, e.g.
// environment: { name: "mr/$CI_MERGE_REQUEST_IID" } — a per-MR preview, not a
// release target.
func mrScopedEnv(env *yaml.Node) bool {
	if env == nil {
		return false
	}
	name := ""
	switch env.Kind {
	case yaml.ScalarNode:
		name = env.Value
	case yaml.MappingNode:
		if n := parser.FindKey(env, "name"); n != nil && n.Kind == yaml.ScalarNode {
			name = n.Value
		}
	}
	lower := strings.ToLower(name)
	return strings.HasPrefix(lower, "mr/") || strings.Contains(lower, "merge_request") ||
		strings.Contains(lower, "merge-request") || strings.Contains(name, "CI_MERGE_REQUEST")
}

// releaseSigningRe matches script lines that cryptographically sign an artifact.
var releaseSigningRe = mustCompilePrefiltered(
	`\bcosign\s+sign\b` +
		`|\bgpg\b.*--detach-sign\b` +
		`|\bgpg\b.*\s-b\b` +
		`|\bnotation\s+sign\b` +
		`|\bslsa-verifier\b` +
		// Sigstore-backed provenance and attestations from the publish step:
		// npm publish --provenance, twine upload --attestations, uv publish
		// --trusted-publishing with attestations, and GitLab's attest step.
		`|\bnpm\b[^|;&]*\bpublish\b[^|;&]*--provenance\b` +
		`|\b(?:twine\s+upload|uv\s+publish)\b[^|;&]*--attestations\b` +
		`|\bgh\s+attestation\b|\bcosign\s+attest\b` +
		// podman, buildah and skopeo sign while they push (#1556): a GPG
		// simple signature or a sigstore signature that a consumer's
		// policy.json verifies.
		`|\b(?:podman|buildah|skopeo)\b[^|;&]*\s--sign-by(?:-sigstore(?:-private-key)?)?\b`,
)

func (r *gl045) Check(doc *yaml.Node, file string) []finding.Finding {
	var findings []finding.Finding
	in := NewInheritance(doc)
	used := gl045UsedTemplates(in, doc)
	fileVars := literalVariables(parser.FindKey(in.mapping, "variables"))

	parser.EachJob(doc, func(name *yaml.Node, own *yaml.Node) {
		// A hidden template never runs itself. When a job in this file
		// extends it or merges it in through a YAML anchor, that job is
		// judged with what it inherits; a template nobody here uses is a
		// library template and is judged as written.
		if strings.HasPrefix(name.Value, ".") && used[name.Value] {
			return
		}
		job := in.Effective(own)
		if !IsDeployLikeJob(name.Value, job) {
			return
		}
		// A per-MR preview deployment is ephemeral, not a consumer release.
		if mrScopedEnv(parser.FindKey(job, "environment")) {
			return
		}
		// A job disabled by rules: (every entry when: never) never runs.
		if rules := in.Key(own, "rules"); rules != nil && rules.Kind == yaml.SequenceNode && onlyNever(rules) {
			return
		}

		lines := CollectJobScriptLines(job)
		if len(lines) == 0 {
			return
		}

		var pushLine *yaml.Node
		hasSigning := false
		deploys := false

		// The push target is read with the job's variables: expanded, as
		// GitLab does, so an own-registry :latest or a per-branch tag held
		// in a variable is recognised like the literal one.
		vars := map[string]string{}
		for k, v := range fileVars {
			vars[k] = v
		}
		for k, v := range literalVariables(parser.FindKey(job, "variables")) {
			vars[k] = v
		}
		for _, line := range lines {
			if pushLine == nil && releasePushRe.MatchString(line.Value) {
				target := gl045PushTarget(expandVars(line.Value, vars, "", 0))
				if !ephemeralTagRe.MatchString(target) && !internalRegistryLatestRe.MatchString(target) {
					pushLine = line
				}
			}
			if releaseSigningRe.MatchString(line.Value) {
				hasSigning = true
			}
			if gl045DeployRe.MatchString(line.Value) {
				deploys = true
			}
		}

		// A job that deploys the artifact it built is not publishing a consumer
		// release, so there is no signature for a downstream consumer to verify.
		if pushLine == nil || hasSigning || deploys {
			return
		}

		findings = append(findings, finding.Finding{
			RuleID:   "GL045",
			Severity: finding.Warn,
			Job:      name.Value,
			Message:  "release job pushes artifacts without a signing step — consumers cannot verify artifact integrity; add cosign, gpg --detach-sign, or notation sign",
			File:     file,
			Line:     pushLine.Line,
			Col:      pushLine.Column,
		})
	})

	return findings
}

// gl045UsedTemplates returns the hidden templates that a job of this file
// runs: through extends:, directly or through other templates, or merged in
// through a YAML anchor, which leaves the template's script nodes in the job.
func gl045UsedTemplates(in *Inheritance, doc *yaml.Node) map[string]bool {
	used := map[string]bool{}
	scripts := map[*yaml.Node]bool{}
	parser.EachJob(doc, func(name *yaml.Node, job *yaml.Node) {
		if strings.HasPrefix(name.Value, ".") {
			return
		}
		for _, base := range in.extendsAncestors(job) {
			used[base] = true
		}
		for _, key := range []string{"before_script", "script", "after_script"} {
			if n := parser.FindKey(job, key); n != nil {
				scripts[n] = true
			}
		}
	})
	parser.EachJob(doc, func(name *yaml.Node, job *yaml.Node) {
		if !strings.HasPrefix(name.Value, ".") || used[name.Value] {
			return
		}
		for _, key := range []string{"before_script", "script", "after_script"} {
			if n := parser.FindKey(job, key); n != nil && scripts[n] {
				used[name.Value] = true
				return
			}
		}
	})
	return used
}

// skopeoDestRe matches a docker:// operand of a skopeo command.
var skopeoDestRe = mustCompilePrefiltered(`docker://[^\s|;&"']+`)

// gl045PushTarget returns the part of a push line that names where it pushes.
// skopeo copy reads from its first docker:// operand and writes to its last,
// so only the last counts: a copy of a per-branch build to an external
// :latest is a release, whatever the source's tag (#1558 sample). Other push
// lines are taken whole.
func gl045PushTarget(line string) string {
	if !strings.Contains(line, "skopeo") {
		return line
	}
	ops := skopeoDestRe.FindAllStringIndex(line, -1)
	if len(ops) == 0 {
		return line
	}
	last := ops[len(ops)-1]
	return line[last[0]:last[1]]
}
