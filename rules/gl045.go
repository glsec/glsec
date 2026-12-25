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
		`|\b` + cranePushPattern +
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
		`|:\$\{?CI_COMMIT_REF_SLUG\}?|:\$\{?CI_COMMIT_REF_NAME\}?|:\$\{?CI_COMMIT_BRANCH\}?(?:$|[^\w$])` +
		`|--tag[= ]\$?\{?CI_COMMIT_REF_SLUG\}?`,
)

// gl045DeployRe matches a command that deploys an artifact — runs it on
// infrastructure — rather than publishing it for consumers to download. A job
// that pushes an image and then brings it up (docker compose up, kubectl apply,
// helm upgrade) is a deployment, not a signable consumer release: nobody
// downstream verifies a signature on it (#1376). kubectl takes global flags
// before the subcommand (kubectl -n prod rollout restart).
var gl045DeployRe = mustCompilePrefiltered(
	`\bdocker(?:\s+compose|-compose)\b[^|;&\n]*\bup\b` +
		`|\bdocker\s+stack\s+deploy\b` +
		`|\bdocker\s+service\s+(?:create|update)\b` +
		`|\bkubectl(?:\s+-[^\s=]+(?:=\S+|\s+[^-\s]\S*)?)*\s+(?:apply|rollout)\b` +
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
	fileVars := literalVariables(parser.FindKey(in.mapping, "variables"))
	signedLater := gl045SignedByLaterJob(in, doc)

	parser.EachJob(doc, func(name *yaml.Node, job *yaml.Node) {
		if !IsDeployLikeJob(name.Value, job) {
			return
		}
		// A per-MR preview deployment is ephemeral, not a consumer release.
		if mrScopedEnv(parser.FindKey(job, "environment")) {
			return
		}
		// An image pushed by a job that runs only in merge request pipelines
		// is a preview of the change. A package published there (npm
		// publish, twine upload) is still a release on its index.
		mrOnly := runsOnlyInMRPipelines(in, job)
		// A job disabled by rules: (every entry when: never, also through
		// extends:) never runs.
		if rules := in.Key(job, "rules"); rules != nil && rules.Kind == yaml.SequenceNode && onlyNever(rules) {
			return
		}

		lines := CollectJobScriptLines(in.WithDefaultScripts(job, job))
		if len(lines) == 0 {
			return
		}
		// An inherited before_script is often a library of shell functions
		// for all jobs: a deploy function defined there says nothing about
		// what this job runs (#1640).
		own := map[*yaml.Node]bool{}
		for _, l := range CollectJobScriptLines(job) {
			own[l] = true
		}

		var pushLine *yaml.Node
		hasSigning := false
		deploys := false

		// The push target is read with the job's variables: expanded, as
		// GitLab does, so an own-registry :latest or a per-branch tag held
		// in a variable is recognised like the literal one.
		// In a job that runs only in tag pipelines the ref name and slug are
		// the tag, so a push of :$CI_COMMIT_REF_NAME is a versioned release.
		tagOnly := gl045TagOnly(in.Key(job, "rules"), in.Key(job, "only"))
		vars := map[string]string{}
		for k, v := range fileVars {
			vars[k] = v
		}
		for k, v := range literalVariables(parser.FindKey(in.Effective(job), "variables")) {
			vars[k] = v
		}
		// A rules: entry that sets a variable replaces it where the entry
		// matches (a tag-only entry pushing :$CI_COMMIT_TAG), so its other
		// values tell nothing about that run.
		for _, name := range rulesVariableNames(in.Key(job, "rules")) {
			delete(vars, name)
		}
		for _, line := range lines {
			if pushLine == nil && releasePushRe.MatchString(line.Value) && !craneRetagsSame(line.Value) &&
				(!mrOnly || packagePublishRe.MatchString(line.Value)) {
				if !gl045NotRelease(gl045PushTarget(line.Value), tagOnly) &&
					!gl045NotRelease(gl045PushTarget(expandVars(line.Value, vars, "", 0)), tagOnly) {
					pushLine = line
				}
			}
			if releaseSigningRe.MatchString(line.Value) {
				hasSigning = true
			}
			if own[line] && gl045DeployRe.MatchString(line.Value) {
				deploys = true
			}
		}

		// A job that deploys the artifact it built is not publishing a consumer
		// release, so there is no signature for a downstream consumer to verify.
		if pushLine == nil || hasSigning || deploys || signedLater[name.Value] {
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

// gl045SignedByLaterJob returns the jobs that a signing job of the file names
// in needs: or dependencies:. Signing in a job of its own, after the push, is
// a common layout: cosign sign on the pushed digest in a sign stage.
func gl045SignedByLaterJob(in *Inheritance, doc *yaml.Node) map[string]bool {
	signed := map[string]bool{}
	parser.EachJob(doc, func(name *yaml.Node, job *yaml.Node) {
		if strings.HasPrefix(name.Value, ".") {
			return
		}
		eff := in.EffectiveScripts(job)
		signs := false
		for _, line := range CollectJobScriptLines(eff) {
			if releaseSigningRe.MatchString(line.Value) {
				signs = true
				break
			}
		}
		if !signs {
			return
		}
		for _, key := range []string{"needs", "dependencies"} {
			list := parser.FindKey(eff, key)
			if list == nil || list.Kind != yaml.SequenceNode {
				continue
			}
			for _, item := range list.Content {
				switch item.Kind {
				case yaml.ScalarNode:
					signed[item.Value] = true
				case yaml.MappingNode:
					if j := parser.FindKey(item, "job"); j != nil && j.Kind == yaml.ScalarNode {
						signed[j.Value] = true
					}
				}
			}
		}
	})
	return signed
}

// packagePublishRe matches a push to a package index rather than an image
// registry.
var packagePublishRe = mustCompilePrefiltered(`\b(?:twine\s+upload|cargo\s+publish|npm\s+publish|goreleaser\s+release|helm\s+push)\b`)

// craneRetagsSame reports a crane tag that gives an image the tag it already
// has (crane tag app:$CI_COMMIT_SHA $CI_COMMIT_SHA): nothing new is published.
func craneRetagsSame(line string) bool {
	if !strings.Contains(line, "crane") {
		return false
	}
	for _, cmd := range shellCommands(line) {
		words := commandWords(cmd.text)
		if commandName(words) != "crane" {
			continue
		}
		sub, positional, _ := craneArgs(words)
		if sub != "tag" || len(positional) < 2 {
			return false
		}
		src := positional[0]
		repo := imageRepository(src)
		return len(src) > len(repo)+1 && src[len(repo)+1:] == positional[1]
	}
	return false
}

// gl045NotRelease reports a push target that is a per-MR preview, a moving
// branch tag or the own registry's :latest.
func gl045NotRelease(target string, tagOnly bool) bool {
	if internalRegistryLatestRe.MatchString(target) {
		return true
	}
	if tagOnly {
		return mrTagRe.MatchString(target)
	}
	return ephemeralTagRe.MatchString(target)
}

// mrTagRe is the per-merge-request part of ephemeralTagRe.
var mrTagRe = mustCompilePrefiltered(`(?i)mr-\$?\{?CI_MERGE_REQUEST|[:=]\s*mr-|\bCI_MERGE_REQUEST_IID\b|\bCI_MERGE_REQUEST_REF_PATH\b`)

// tagRuleRe matches a rules: if: that is true only in a tag pipeline:
// $CI_COMMIT_TAG, a != null or =~ test of it, also as an operand of &&.
var tagRuleRe = mustCompilePrefiltered(`^(?:[^|]*&&\s*)?\$\{?CI_COMMIT_TAG\}?(?:\s*(?:!=\s*null|=~\s*/[^/]*/[a-z]*))?(?:\s*&&[^|]*)?$`)

// gl045TagOnly reports a job that runs only in tag pipelines: every rules:
// entry that can run it tests $CI_COMMIT_TAG, or only: lists nothing but tags.
func gl045TagOnly(rules, only *yaml.Node) bool {
	if rules != nil && rules.Kind == yaml.SequenceNode {
		runnable := 0
		for _, entry := range rules.Content {
			if w := parser.FindKey(entry, "when"); w != nil && w.Value == "never" {
				continue
			}
			cond := parser.FindKey(entry, "if")
			if cond == nil || !tagRuleRe.MatchString(strings.TrimSpace(cond.Value)) {
				return false
			}
			runnable++
		}
		return runnable > 0
	}
	if only == nil {
		return false
	}
	refs := only
	if only.Kind == yaml.MappingNode {
		refs = parser.FindKey(only, "refs")
	}
	if refs == nil || refs.Kind != yaml.SequenceNode || len(refs.Content) == 0 {
		return false
	}
	for _, r := range refs.Content {
		if r.Value != "tags" {
			return false
		}
	}
	return true
}

// rulesVariableNames returns the names that the entries of a rules: list set
// in their variables:.
func rulesVariableNames(rules *yaml.Node) []string {
	if rules == nil || rules.Kind != yaml.SequenceNode {
		return nil
	}
	var names []string
	for _, entry := range rules.Content {
		vars := parser.FindKey(entry, "variables")
		if vars == nil || vars.Kind != yaml.MappingNode {
			continue
		}
		for i := 0; i+1 < len(vars.Content); i += 2 {
			names = append(names, vars.Content[i].Value)
		}
	}
	return names
}

// skopeoDestRe matches a docker:// operand of a skopeo command.
var skopeoDestRe = mustCompilePrefiltered(`docker://[^\s|;&"']+`)

// gl045PushTarget returns the part of a push line that names where it pushes.
// skopeo copy reads from its first docker:// operand and writes to its last,
// so only the last counts: a copy of a per-branch build to an external
// :latest is a release, whatever the source's tag (#1558 sample). Other push
// lines are taken whole.
func gl045PushTarget(line string) string {
	// crane writes the references craneWrittenRefs names; crane tag SRC TAG
	// writes SRC's repository with TAG, so `crane tag $CI_REGISTRY_IMAGE/x:sha
	// latest` is the own registry's :latest.
	if strings.Contains(line, "crane") {
		for _, cmd := range shellCommands(line) {
			words := commandWords(cmd.text)
			if commandName(words) != "crane" {
				continue
			}
			if refs := craneWrittenRefs(words); len(refs) > 0 {
				return strings.Join(refs, " ")
			}
		}
	}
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
