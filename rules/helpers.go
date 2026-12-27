// Copyright The glsec Authors
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"strings"

	"github.com/glsec/glsec/internal/finding"
	"github.com/glsec/glsec/internal/parser"
	"gopkg.in/yaml.v3"
)

// deployLikeKeywords covers job and stage names that indicate deployment,
// release, or artifact publishing activity.
var deployLikeKeywords = []string{
	"deploy", "release", "publish", "rollout",
	"migrat", "provision", "ship", "push", "upload", "dist",
}

// IsDeployLikeJob returns true when the job name, stage name, or presence of
// an environment: key indicates deployment, release, or artifact publishing.
// Used by rules that need to identify jobs that mutate external state.
func IsDeployLikeJob(jobName string, job *yaml.Node) bool {
	if env := parser.FindKey(job, "environment"); env != nil && !envActionNoDeploy(env) {
		return true
	}
	if deployLikeName(strings.ToLower(jobName), deployLikeKeywords) {
		return true
	}
	if stageNode := parser.FindKey(job, "stage"); stageNode != nil && stageNode.Kind == yaml.ScalarNode {
		return deployLikeName(strings.ToLower(stageNode.Value), deployLikeKeywords)
	}
	return false
}

// windowsTagRe matches runner tags that select a Windows runner, such as
// windows, saas-windows-medium-amd64 or shared-windows.
var windowsTagRe = mustCompilePrefiltered(`(?i)\bwindows\b`)

// RunsOnWindows reports whether the job's runner tags select a Windows runner,
// where scripts run in PowerShell rather than a POSIX shell.
func (in *Inheritance) RunsOnWindows(job *yaml.Node) bool {
	tags := in.Key(job, "tags")
	if tags == nil || tags.Kind != yaml.SequenceNode {
		return false
	}
	for _, t := range tags.Content {
		if t.Kind == yaml.ScalarNode && windowsTagRe.MatchString(t.Value) {
			return true
		}
	}
	return false
}

// maxExtendsDepth is the number of extends: levels GitLab resolves.
// https://docs.gitlab.com/ci/yaml/#extends
const maxExtendsDepth = 11

// Inheritance resolves the keys a job inherits within one file. It indexes the
// top-level keys once, so following extends: chains stays cheap however many
// jobs the file has.
type Inheritance struct {
	mapping *yaml.Node
	jobs    map[string]*yaml.Node
	hidden  map[*yaml.Node]bool
	// defaultScripts reports a before_script, after_script or hooks: under
	// default: or at the top level, which WithDefaultScripts adds to jobs.
	defaultScripts bool
}

func NewInheritance(doc *yaml.Node) *Inheritance {
	mapping := parser.Unwrap(doc)
	in := &Inheritance{mapping: mapping, jobs: map[string]*yaml.Node{}}
	if mapping.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(mapping.Content); i += 2 {
			name := mapping.Content[i].Value
			if _, ok := in.jobs[name]; !ok {
				in.jobs[name] = mapping.Content[i+1]
			}
			if strings.HasPrefix(name, ".") {
				if in.hidden == nil {
					in.hidden = map[*yaml.Node]bool{}
				}
				in.hidden[mapping.Content[i+1]] = true
			}
		}
		def := parser.FindKey(mapping, "default")
		for _, key := range defaultScriptKeys {
			if def != nil && parser.FindKey(def, key) != nil || key != "hooks" && in.jobs[key] != nil {
				in.defaultScripts = true
			}
		}
	}
	return in
}

// defaultScriptKeys are the script keywords a job takes from default:, and
// apart from hooks: also from the deprecated top-level keywords.
var defaultScriptKeys = []string{"before_script", "after_script", "hooks"}

// WithDefaultScripts returns view, the job or its Effective, with the
// before_script, after_script and hooks: the job takes from default: or the
// top level added, for rules that read the job's script lines (#1640). GitLab
// runs them in every job that doesn't set its own, here or in a template it
// extends, and doesn't leave them out through inherit:default. A hidden job
// doesn't run, so it gets none; the jobs that extend it do. view is returned
// as is when nothing is added.
func (in *Inheritance) WithDefaultScripts(job, view *yaml.Node) *yaml.Node {
	if !in.defaultScripts || view == nil || view.Kind != yaml.MappingNode || in.hidden[job] || parser.FindKey(view, "trigger") != nil {
		return view
	}
	def := parser.FindKey(in.mapping, "default")
	var add []*yaml.Node
	for _, key := range defaultScriptKeys {
		if own := parser.FindKey(view, key); own != nil && !isNullNode(own) {
			continue
		}
		v := in.Key(job, key)
		if v == nil || (def == nil || v != parser.FindKey(def, key)) && (key == "hooks" || v != in.jobs[key]) {
			continue
		}
		add = append(add, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, v)
	}
	if add == nil {
		return view
	}
	dropUncalledFunctions(view, add)
	out := &yaml.Node{Kind: view.Kind, Tag: view.Tag, Line: view.Line, Column: view.Column, Style: view.Style}
	out.Content = make([]*yaml.Node, 0, len(view.Content)+len(add))
	for i := 0; i+1 < len(view.Content); i += 2 {
		if isNullNode(view.Content[i+1]) && parser.FindKey(&yaml.Node{Kind: yaml.MappingNode, Content: add}, view.Content[i].Value) != nil {
			continue
		}
		out.Content = append(out.Content, view.Content[i], view.Content[i+1])
	}
	out.Content = append(out.Content, add...)
	return out
}

// shellFunctionRe matches a shell function definition: name() { or
// function name {.
var shellFunctionRe = mustCompilePrefiltered(`(?m)^[ \t]*(?:function[ \t]+([A-Za-z_][\w-]*)(?:[ \t]*\(\))?|([A-Za-z_][\w-]*)[ \t]*\(\))[ \t]*\{`)

// dropUncalledFunctions replaces the inherited script blocks in add, a list
// of key and value nodes, with copies whose items leave out the shell
// functions the job never calls. An inherited before_script is often a
// library of functions for all jobs, and a function only runs where a job
// calls it: a deploy function defined for one job doesn't make every job a
// deploy job (#1640). A function counts as called when its name stands as a
// word in a line of the job, in inherited text outside a function, or in a
// called function. Each left-out function keeps its line breaks, so the
// lines reported after it stay where they are.
func dropUncalledFunctions(view *yaml.Node, add []*yaml.Node) {
	type fn struct {
		name       string
		start, end int // the definition through its closing brace
	}
	funcs := map[*yaml.Node][]fn{}
	for i := 1; i < len(add); i += 2 {
		if !isScriptList(add[i]) {
			continue
		}
		for _, item := range add[i].Content {
			if item.Kind != yaml.ScalarNode || !strings.Contains(item.Value, "{") ||
				!strings.Contains(item.Value, "()") && !strings.Contains(item.Value, "function") {
				continue
			}
			for _, m := range shellFunctionRe.FindAllStringSubmatchIndex(item.Value, -1) {
				if fs := funcs[item]; len(fs) > 0 && m[0] < fs[len(fs)-1].end {
					continue // nested in the previous function
				}
				end := braceEnd(item.Value, m[1]-1)
				if end < 0 {
					delete(funcs, item) // not read reliably: keep the item whole
					break
				}
				name := ""
				if m[2] >= 0 {
					name = item.Value[m[2]:m[3]]
				} else {
					name = item.Value[m[4]:m[5]]
				}
				funcs[item] = append(funcs[item], fn{name, m[0], end})
			}
		}
	}
	if len(funcs) == 0 {
		return
	}
	// The text outside any function: the job's lines and the inherited
	// lines with their functions cut out.
	var outside []string
	for _, l := range CollectJobScriptLines(view) {
		outside = append(outside, l.Value)
	}
	for i := 1; i < len(add); i += 2 {
		if !isScriptList(add[i]) {
			continue
		}
		for _, item := range add[i].Content {
			rest, at := "", 0
			for _, f := range funcs[item] {
				rest += item.Value[at:f.start] + "\n"
				at = f.end
			}
			outside = append(outside, rest+item.Value[at:])
		}
	}
	called := map[string]bool{}
	usedBy := func(f fn) bool {
		for _, t := range outside {
			if nameUses(t, f.name, 1) > 0 {
				return true
			}
		}
		for item, gs := range funcs {
			for _, g := range gs {
				if called[g.name] && g.name != f.name && nameUses(item.Value[g.start:g.end], f.name, 1) > 0 {
					return true
				}
			}
		}
		return false
	}
	for changed := true; changed; {
		changed = false
		for _, fs := range funcs {
			for _, f := range fs {
				if !called[f.name] && usedBy(f) {
					called[f.name], changed = true, true
				}
			}
		}
	}
	for i := 1; i < len(add); i += 2 {
		block := add[i]
		if !isScriptList(block) {
			continue
		}
		var kept []*yaml.Node
		changed := false
		for _, item := range block.Content {
			text, at := "", 0
			for _, f := range funcs[item] {
				if !called[f.name] {
					text += item.Value[at:f.start] + strings.Repeat("\n", strings.Count(item.Value[f.start:f.end], "\n"))
					at = f.end
				}
			}
			if at == 0 {
				kept = append(kept, item)
				continue
			}
			changed = true
			text += item.Value[at:]
			if strings.TrimSpace(text) == "" {
				continue
			}
			cut := *item
			cut.Value = text
			kept = append(kept, &cut)
		}
		if changed {
			add[i] = &yaml.Node{Kind: block.Kind, Tag: block.Tag, Line: block.Line, Column: block.Column, Style: block.Style, Content: kept}
		}
	}
}

// braceEnd returns the index after the brace that closes the one at open in
// a shell script, skipping quoted text and comments, or -1 when it doesn't
// close.
func braceEnd(s string, open int) int {
	depth := 0
	for i := open; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\':
			i++
		case c == '\'':
			j := strings.IndexByte(s[i+1:], '\'')
			if j < 0 {
				return -1
			}
			i += j + 1
		case c == '"':
			for i++; i < len(s) && s[i] != '"'; i++ {
				if s[i] == '\\' {
					i++
				}
			}
		case c == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t' || s[i-1] == '\n'):
			j := strings.IndexByte(s[i:], '\n')
			if j < 0 {
				return -1
			}
			i += j
		case c == '{':
			depth++
		case c == '}':
			if depth--; depth == 0 {
				return i + 1
			}
		}
	}
	return -1
}

// nameUses counts the places, up to max, where name stands in text as a
// word of its own: not inside a longer name such as name_2 or my-name.
func nameUses(text, name string, max int) int {
	n := 0
	for i := strings.Index(text, name); i >= 0 && n < max; {
		end := i + len(name)
		if (i == 0 || !isWordByte(text[i-1])) && (end == len(text) || !isWordByte(text[end])) {
			n++
		}
		next := strings.Index(text[end:], name)
		if next < 0 {
			break
		}
		i = end + next
	}
	return n
}

// ownLinesFirst returns the job's script lines followed by those it takes
// from default: or the top level, for a rule that reports one line per job:
// a line in the job stays the one reported when an inherited block has one
// too (#1640).
func (in *Inheritance) ownLinesFirst(job *yaml.Node) []*yaml.Node {
	lines := CollectJobScriptLines(job)
	view := in.WithDefaultScripts(job, job)
	if view == job {
		return lines
	}
	own := make(map[*yaml.Node]bool, len(lines))
	for _, l := range lines {
		own[l] = true
	}
	for _, l := range CollectJobScriptLines(view) {
		if !own[l] {
			lines = append(lines, l)
		}
	}
	return lines
}

// DefaultValueUsers returns the value of key under default: and the jobs
// that run with it: visible jobs that neither set key themselves or through
// extends: nor leave it out through inherit:default. A trigger job takes no
// image or services, so it is left out. GitLab expands variables in that
// value per job, with the job's own variables (#1647).
func (in *Inheritance) DefaultValueUsers(key string) (value *yaml.Node, names, jobs []*yaml.Node) {
	def := parser.FindKey(in.mapping, "default")
	if def == nil {
		return nil, nil, nil
	}
	value = parser.FindKey(def, key)
	if value == nil || isNullNode(value) {
		return nil, nil, nil
	}
	parser.EachJob(in.mapping, func(name, job *yaml.Node) {
		if in.hidden[job] || in.Key(job, "trigger") != nil || in.Key(job, key) != value {
			return
		}
		names = append(names, name)
		jobs = append(jobs, job)
	})
	return value, names, jobs
}

// EffectiveScripts is the job's Effective with the script blocks it takes
// from default: or the top level (#1640).
func (in *Inheritance) EffectiveScripts(job *yaml.Node) *yaml.Node {
	return in.WithDefaultScripts(job, in.Effective(job))
}

// IncludedOverride reports whether job can only be a partial override of a
// job from an included file (#978): the file has an include:, and neither the
// job nor a template it extends in this file has a script:, trigger: or run:.
// GitLab merges such a job into the included job of the same name, so a key
// it lacks here, such as rules:, may come from there.
func (in *Inheritance) IncludedOverride(job *yaml.Node) bool {
	if parser.FindKey(in.mapping, "include") == nil {
		return false
	}
	for _, key := range []string{"script", "trigger", "run"} {
		if in.Key(job, key) != nil {
			return false
		}
	}
	return true
}

// eachIncludeItem calls fn for every include entry of doc: the top-level
// include: (job is empty) and each job's trigger:include, which takes the same
// entries and loads the child pipeline's configuration (#1162). A template's
// entry is visited once, in the template, for every job that extends it.
func eachIncludeItem(doc *yaml.Node, fn func(item *yaml.Node, job string)) {
	for _, item := range parser.IncludeItems(parser.FindKey(parser.Unwrap(doc), "include")) {
		fn(item, "")
	}
	seen := map[*yaml.Node]bool{}
	parser.EachJob(doc, func(name, job *yaml.Node) {
		trigger := parser.FindKey(job, "trigger")
		if trigger == nil {
			return
		}
		include := parser.FindKey(trigger, "include")
		if include == nil || seen[include] {
			return
		}
		seen[include] = true
		for _, item := range parser.IncludeItems(include) {
			fn(item, name.Value)
		}
	})
}

// Key returns the value of key that applies to job: its own, else from the
// jobs it extends in the same file (later entries of an extends: list override
// earlier ones), else from default:, else from the top-level
// before_script:/after_script:. Jobs in included files are not followed.
func (in *Inheritance) Key(job *yaml.Node, key string) *yaml.Node {
	// A null value removes what extends: would give the job, but GitLab
	// still fills the key from default: (#1503).
	if v := in.extendedKey(job, key, 0, map[*yaml.Node]bool{}); v != nil && !isNullNode(v) {
		return v
	}
	if in.Inherits(job, "default", key) {
		if def := parser.FindKey(in.mapping, "default"); def != nil {
			if v := parser.FindKey(def, key); v != nil {
				return v
			}
		}
		if key == "before_script" || key == "after_script" {
			return in.jobs[key]
		}
	}
	return nil
}

// idTokens returns the id_tokens: mapping that applies to job, resolved
// through Key so a token set under default: reaches every job that inherits
// it (#1637), and whether it came from default: rather than the job or a
// template it extends.
func (in *Inheritance) idTokens(job *yaml.Node) (*yaml.Node, bool) {
	v := in.Key(job, "id_tokens")
	if v == nil || v.Kind != yaml.MappingNode {
		return nil, false
	}
	if def := parser.FindKey(in.mapping, "default"); def != nil && parser.FindKey(def, "id_tokens") == v {
		// A trigger job accepts only a limited set of keywords and
		// id_tokens is not one of them, so it never receives a token
		// from default: (#1644 review).
		if in.Key(job, "trigger") != nil {
			return nil, false
		}
		return v, true
	}
	return v, false
}

func (in *Inheritance) extendedKey(job *yaml.Node, key string, depth int, seen map[*yaml.Node]bool) *yaml.Node {
	if job == nil || job.Kind != yaml.MappingNode || seen[job] {
		return nil
	}
	seen[job] = true
	own := parser.FindKey(job, key)
	if own != nil && own.Kind != yaml.MappingNode {
		return own
	}
	ext := parser.FindKey(job, "extends")
	if ext == nil || depth >= maxExtendsDepth {
		return own
	}
	parents := []*yaml.Node{ext}
	if ext.Kind == yaml.SequenceNode {
		parents = ext.Content
	}
	if own != nil {
		// GitLab deep-merges a mapping with the same key's mappings along the
		// chain, later extends: entries winning (#1503).
		var base *yaml.Node
		for _, p := range parents {
			if p.Kind != yaml.ScalarNode {
				continue
			}
			if v := in.extendedKey(in.jobs[p.Value], key, depth+1, seen); v != nil && v.Kind == yaml.MappingNode {
				base = mergeMappings(base, v)
			}
		}
		if base == nil {
			return own
		}
		return mergeMappings(base, own)
	}
	for i := len(parents) - 1; i >= 0; i-- {
		if parents[i].Kind != yaml.ScalarNode {
			continue
		}
		if v := in.extendedKey(in.jobs[parents[i].Value], key, depth+1, seen); v != nil {
			return v
		}
	}
	return nil
}

// Chain returns the values of key along the job's extends: chain in this
// file, the job's own first, for keys GitLab deep-merges such as artifacts:
// and trigger:. default: is not included.
func (in *Inheritance) Chain(job *yaml.Node, key string) []*yaml.Node {
	var out []*yaml.Node
	in.chain(job, key, 0, map[*yaml.Node]bool{}, &out)
	return out
}

func (in *Inheritance) chain(job *yaml.Node, key string, depth int, seen map[*yaml.Node]bool, out *[]*yaml.Node) {
	if job == nil || job.Kind != yaml.MappingNode || seen[job] || depth > maxExtendsDepth {
		return
	}
	seen[job] = true
	if v := parser.FindKey(job, key); v != nil {
		// null removes the key: nothing further up the chain applies (#1503).
		if isNullNode(v) {
			return
		}
		*out = append(*out, v)
	}
	ext := parser.FindKey(job, "extends")
	if ext == nil {
		return
	}
	parents := []*yaml.Node{ext}
	if ext.Kind == yaml.SequenceNode {
		parents = ext.Content
	}
	for i := len(parents) - 1; i >= 0; i-- {
		if parents[i].Kind == yaml.ScalarNode {
			in.chain(in.jobs[parents[i].Value], key, depth+1, seen, out)
		}
	}
}

// Effective returns the job with what it inherits through extends: in this
// file merged in, the way GitLab merges it: mappings key by key and
// recursively, any other value replaced by the inheriting job's own; of
// several extends: entries the later one wins. default: is not merged in. A
// job without extends: is returned as is. Check ExtendsResolved first where a
// base in another file could change the answer.
func (in *Inheritance) Effective(job *yaml.Node) *yaml.Node {
	return in.effective(job, 0)
}

// effective has no seen set: the depth limit already bounds a cycle, and the
// common case, a job without extends:, then allocates nothing.
func (in *Inheritance) effective(job *yaml.Node, depth int) *yaml.Node {
	if job == nil || job.Kind != yaml.MappingNode || depth >= maxExtendsDepth {
		return job
	}
	ext := parser.FindKey(job, "extends")
	if ext == nil {
		return withoutNulls(job)
	}
	parents := []*yaml.Node{ext}
	if ext.Kind == yaml.SequenceNode {
		parents = ext.Content
	}
	var merged *yaml.Node
	for _, p := range parents {
		if base := in.jobs[p.Value]; p.Kind == yaml.ScalarNode && base != nil {
			merged = mergeMappings(merged, in.effective(base, depth+1))
		}
	}
	return mergeMappings(merged, job)
}

// Has reports whether the job or a template it extends in this file sets key.
// It allocates nothing, so a rule can call it before Effective to skip jobs
// that inherit nothing it looks at.
func (in *Inheritance) Has(job *yaml.Node, key string) bool {
	return in.has(job, key, 0)
}

func (in *Inheritance) has(job *yaml.Node, key string, depth int) bool {
	if job == nil || job.Kind != yaml.MappingNode || depth >= maxExtendsDepth {
		return false
	}
	if parser.FindKey(job, key) != nil {
		return true
	}
	ext := parser.FindKey(job, "extends")
	switch {
	case ext == nil:
		return false
	case ext.Kind == yaml.ScalarNode:
		return in.has(in.jobs[ext.Value], key, depth+1)
	}
	for _, p := range ext.Content {
		if p.Kind == yaml.ScalarNode && in.has(in.jobs[p.Value], key, depth+1) {
			return true
		}
	}
	return false
}

// mergeMappings returns over merged on top of base, without changing either.
func mergeMappings(base, over *yaml.Node) *yaml.Node {
	if base == nil || base.Kind != yaml.MappingNode || over.Kind != yaml.MappingNode {
		return over
	}
	out := &yaml.Node{Kind: yaml.MappingNode, Tag: over.Tag, Line: over.Line, Column: over.Column}
	out.Content = make([]*yaml.Node, len(base.Content), len(base.Content)+len(over.Content))
	copy(out.Content, base.Content)
	n := len(base.Content)
	// A job has a few dozen keys at most: a linear search allocates nothing.
	for i := 0; i+1 < len(over.Content); i += 2 {
		k, v := over.Content[i], over.Content[i+1]
		j := 0
		for j+1 < n && out.Content[j].Value != k.Value {
			j += 2
		}
		if j+1 < n {
			if isNullNode(v) {
				out.Content = append(out.Content[:j], out.Content[j+2:]...)
				n -= 2
				continue
			}
			out.Content[j] = k
			out.Content[j+1] = mergeMappings(out.Content[j+1], v)
			continue
		}
		if !isNullNode(v) {
			out.Content = append(out.Content, k, v)
		}
	}
	return out
}

// isNullNode reports a null value: `key:` with nothing after it, `null` or
// `~`. In a job, GitLab treats it as the key not being set, and through
// extends: it removes what the job would inherit (#1503).
func isNullNode(n *yaml.Node) bool {
	return n != nil && n.Kind == yaml.ScalarNode && n.ShortTag() == "!!null"
}

// withoutNulls returns the mapping without its null-valued keys, or the
// mapping itself when it has none.
func withoutNulls(m *yaml.Node) *yaml.Node {
	has := false
	for i := 1; i < len(m.Content); i += 2 {
		if isNullNode(m.Content[i]) {
			has = true
			break
		}
	}
	if !has {
		return m
	}
	out := &yaml.Node{Kind: m.Kind, Tag: m.Tag, Line: m.Line, Column: m.Column, Style: m.Style}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if !isNullNode(m.Content[i+1]) {
			out.Content = append(out.Content, m.Content[i], m.Content[i+1])
		}
	}
	return out
}

// ExtendsResolved reports whether every job in the job's extends: chain is
// defined in this file, so Key sees everything the job inherits.
func (in *Inheritance) ExtendsResolved(job *yaml.Node) bool {
	return in.extendsResolved(job, 0, map[*yaml.Node]bool{})
}

func (in *Inheritance) extendsResolved(job *yaml.Node, depth int, seen map[*yaml.Node]bool) bool {
	if job == nil || job.Kind != yaml.MappingNode || seen[job] || depth >= maxExtendsDepth {
		return true
	}
	seen[job] = true
	ext := parser.FindKey(job, "extends")
	if ext == nil {
		return true
	}
	parents := []*yaml.Node{ext}
	if ext.Kind == yaml.SequenceNode {
		parents = ext.Content
	}
	for _, p := range parents {
		base, ok := in.jobs[p.Value]
		if p.Kind != yaml.ScalarNode || !ok || !in.extendsResolved(base, depth+1, seen) {
			return false
		}
	}
	return true
}

// Inherits reports whether the job takes key from what kind names: "default"
// for the default: keyword and the top-level scripts, "variables" for the
// pipeline-level variables.
func (in *Inheritance) Inherits(job *yaml.Node, kind, key string) bool {
	return inheritAllows(in.inheritValue(job, kind), key)
}

// inheritValue returns the job's inherit:<kind>, nil when it has none. GitLab
// deep-merges extends: before it reads the keyword, so a template's inherit:
// applies, and the job overrides it key by key.
func (in *Inheritance) inheritValue(job *yaml.Node, kind string) *yaml.Node {
	if !in.Has(job, "inherit") {
		return nil
	}
	return parser.FindKey(parser.FindKey(in.Effective(job), "inherit"), kind)
}

// inheritAllows reports whether an inherit:<kind> value lets key through:
// false lets nothing through, a list only what it names.
func inheritAllows(value *yaml.Node, key string) bool {
	switch {
	case value == nil:
		return true
	case value.Kind == yaml.ScalarNode:
		return !parser.IsFalse(value)
	case value.Kind == yaml.SequenceNode:
		for _, item := range value.Content {
			if item.Value == key {
				return true
			}
		}
		return false
	}
	return true
}

// hookScriptNode returns the hooks:pre_get_sources_script sequence node for a
// job or default: mapping, or nil. These commands run on the runner before the
// repository is cloned, so they are script lines that security rules must scan.
func hookScriptNode(container *yaml.Node) *yaml.Node {
	hooks := parser.FindKey(container, "hooks")
	if hooks == nil {
		return nil
	}
	return parser.FindKey(hooks, "pre_get_sources_script")
}

// isScriptList reports whether n is a script list whose items are commands: a
// sequence that isn't an unresolved !reference, whose items would be its path.
func isScriptList(n *yaml.Node) bool {
	return n != nil && n.Kind == yaml.SequenceNode && !parser.IsReference(n)
}

// CollectJobScriptLines returns all scalar script lines from a job's
// before_script, script, after_script, and hooks:pre_get_sources_script
// sections, and the shell scripts in its image: and services: (#1160).
func CollectJobScriptLines(job *yaml.Node) []*yaml.Node {
	var lines []*yaml.Node
	appendScalars := func(node *yaml.Node) {
		if !isScriptList(node) {
			return
		}
		for _, item := range node.Content {
			if item.Kind == yaml.ScalarNode {
				lines = append(lines, item)
			}
		}
	}
	for _, key := range []string{"before_script", "script", "after_script"} {
		appendScalars(parser.FindKey(job, key))
	}
	appendScalars(hookScriptNode(job))
	lines = append(lines, parser.RunStepScripts(job)...)
	return append(lines, containerScripts(job)...)
}

// EachScriptBlock calls fn for every script sequence of the file: the
// top-level and default: before_script/after_script, each job's script,
// before_script, after_script and hooks, run: step scripts, and as a block of
// its own, each shell script in image: and services: (#1160). A sequence
// shared by several jobs through a YAML anchor is visited once, for the first
// job that uses it: a rule's result for it doesn't depend on the job, and the
// findings of the other jobs would only be merged by finding.Dedupe (#766).
// Rules whose result depends on the job use EachScriptBlockPerJob.
func EachScriptBlock(doc *yaml.Node, file string, fn func(node *yaml.Node, file, job string)) {
	seen := map[*yaml.Node]bool{}
	EachScriptBlockPerJob(doc, file, func(node *yaml.Node, file, job string) {
		if seen[node] {
			return
		}
		seen[node] = true
		fn(node, file, job)
	})
}

// nodeMemo caches a per-node result within one Check call, for rules that
// walk each job's lines and so meet a line shared through an anchor once per
// job (#766).
type nodeMemo[T any] map[*yaml.Node]T

func (m nodeMemo[T]) get(n *yaml.Node, f func() T) T {
	if v, ok := m[n]; ok {
		return v
	}
	v := f()
	m[n] = v
	return v
}

// EachScriptBlockPerJob is EachScriptBlock without the sharing shortcut: a
// sequence used by several jobs is visited once per job.
func EachScriptBlockPerJob(doc *yaml.Node, file string, fn func(node *yaml.Node, file, job string)) {
	mapping := parser.Unwrap(doc)

	visit := func(node *yaml.Node, job string) {
		if isScriptList(node) {
			fn(node, file, job)
		}
	}
	// One block per script, so that a script shared through an anchor is the
	// same block for every job.
	var blocks map[*yaml.Node]*yaml.Node
	visitContainer := func(container *yaml.Node, job string) {
		for _, script := range containerScripts(container) {
			block := blocks[script]
			if block == nil {
				if blocks == nil {
					blocks = map[*yaml.Node]*yaml.Node{}
				}
				block = &yaml.Node{Kind: yaml.SequenceNode, Line: script.Line, Column: script.Column, Content: []*yaml.Node{script}}
				blocks[script] = block
			}
			fn(block, file, job)
		}
	}

	for _, key := range []string{"before_script", "after_script"} {
		visit(parser.FindKey(mapping, key), "")
	}
	visitContainer(mapping, "")

	if def := parser.FindKey(mapping, "default"); def != nil {
		for _, key := range []string{"before_script", "after_script"} {
			visit(parser.FindKey(def, key), "")
		}
		visit(hookScriptNode(def), "")
		visitContainer(def, "")
	}

	parser.EachJob(doc, func(name *yaml.Node, job *yaml.Node) {
		for _, key := range []string{"script", "before_script", "after_script"} {
			visit(parser.FindKey(job, key), name.Value)
		}
		visit(hookScriptNode(job), name.Value)
		for _, block := range parser.RunStepBlocks(job) {
			fn(block, file, name.Value)
		}
		visitContainer(job, name.Value)
	})
}

// EachScriptLine visits every scalar script line in the document, calling fn
// for each. It covers the same blocks as EachScriptBlock (global, default:, and
// per-job script sections, including hooks:pre_get_sources_script).
// fn receives the line node, the file path, and the job name (empty for
// global and default: sections).
func EachScriptLine(doc *yaml.Node, file string, fn func(line *yaml.Node, file, job string)) {
	EachScriptBlock(doc, file, func(node *yaml.Node, file, job string) {
		for _, item := range node.Content {
			if item.Kind == yaml.ScalarNode {
				fn(item, file, job)
			}
		}
	})
}

// EachScriptLinePerJob is EachScriptLine with every job visited, for rules
// whose result depends on the job.
func EachScriptLinePerJob(doc *yaml.Node, file string, fn func(line *yaml.Node, file, job string)) {
	EachScriptBlockPerJob(doc, file, func(node *yaml.Node, file, job string) {
		for _, item := range node.Content {
			if item.Kind == yaml.ScalarNode {
				fn(item, file, job)
			}
		}
	})
}

// eachVariablesBlock visits every variables: mapping whose values GitLab can
// apply: top-level, default:, each workflow:rules entry, and per job its own
// variables: and each of its rules: entries (#672). A value moved from
// variables: into a rule is committed in the file all the same. fn receives the
// block, the job name (empty for pipeline-level blocks) and the rules: entry
// the block belongs to (nil for plain variables:).
func eachVariablesBlock(doc *yaml.Node, fn func(vars *yaml.Node, job string, rule *yaml.Node)) {
	mapping := parser.Unwrap(doc)
	fn(parser.FindKey(mapping, "variables"), "", nil)
	if def := parser.FindKey(mapping, "default"); def != nil {
		fn(parser.FindKey(def, "variables"), "", nil)
	}
	if workflow := parser.FindKey(mapping, "workflow"); workflow != nil {
		eachRuleVariables(workflow, func(vars, rule *yaml.Node) { fn(vars, "", rule) })
	}
	parser.EachJob(doc, func(name, job *yaml.Node) {
		fn(parser.FindKey(job, "variables"), name.Value, nil)
		eachRuleVariables(job, func(vars, rule *yaml.Node) { fn(vars, name.Value, rule) })
	})
}

// eachRuleVariables calls fn for the variables: of each rules: entry of a job
// or of workflow:.
func eachRuleVariables(container *yaml.Node, fn func(vars, rule *yaml.Node)) {
	rules := parser.FindKey(container, "rules")
	if rules == nil || rules.Kind != yaml.SequenceNode {
		return
	}
	for _, rule := range rules.Content {
		if rule.Kind != yaml.MappingNode {
			continue
		}
		if vars := parser.FindKey(rule, "variables"); vars != nil {
			fn(vars, rule)
		}
	}
}

// scriptMatchPos returns where to report a match that starts at byte off of
// a script item's value: the source line of the match, so a finding inside a
// `|` block points at its command (#974), and the item's column when the
// match is on the item's own line.
func scriptMatchPos(item *yaml.Node, off int) (line, col int) {
	line = parser.ScalarOffsetLine(item, off)
	if line == item.Line {
		col = item.Column
	}
	return line, col
}

// scriptLinePos is scriptMatchPos for the i-th line of a script item.
func scriptLinePos(item *yaml.Node, i int) (line, col int) {
	line = parser.ScalarContentLine(item, i)
	if line == item.Line {
		col = item.Column
	}
	return line, col
}

// fullSHARe matches a word that is exactly a full 40-character commit SHA.
var fullSHARe = mustCompilePrefiltered(`^[0-9a-f]{40}$`)

// dockerRunFlagFindings reports a warning on every script line whose docker
// run command passes the option flag matches, at the option: GL058, GL061 and
// GL077 differ only in the option and the message (#1078). Comment lines are
// skipped.
func dockerRunFlagFindings(doc *yaml.Node, file, ruleID string, flag prefiltered, message string) []finding.Finding {
	var findings []finding.Finding
	EachScriptLine(doc, file, func(line *yaml.Node, file, job string) {
		v := line.Value
		if strings.HasPrefix(strings.TrimSpace(v), "#") {
			return
		}
		if !dockerRunRe.MatchString(v) || !flag.MatchString(v) {
			return
		}
		ln, col := scriptMatchPos(line, flag.FindStringIndex(v)[0])
		findings = append(findings, finding.Finding{
			RuleID:   ruleID,
			Severity: finding.Warn,
			Job:      job,
			Message:  message,
			File:     file,
			Line:     ln,
			Col:      col,
		})
	})
	return findings
}

// malformedRuleEntries returns the entries of a rules: list that GitLab
// rejects with "rule config should be a hash": it flattens nested lists and
// !reference, and every entry left must be a mapping (#1589).
//
// An entry that is a whole $[[ inputs.x ]] takes the input's value, which an
// array input turns into rules.
func malformedRuleEntries(rules *yaml.Node) []*yaml.Node {
	if rules == nil || rules.Kind != yaml.SequenceNode || parser.IsReference(rules) {
		return nil
	}
	var out []*yaml.Node
	for _, item := range rules.Content {
		entry := item
		if entry.Kind == yaml.AliasNode && entry.Alias != nil {
			entry = entry.Alias
		}
		switch {
		case parser.IsReference(entry), entry.Kind == yaml.MappingNode:
		case entry.Kind == yaml.ScalarNode && wholeInputRe.MatchString(entry.Value):
		case entry.Kind == yaml.SequenceNode:
			out = append(out, malformedRuleEntries(entry)...)
		default:
			out = append(out, item)
		}
	}
	return out
}

var wholeInputRe = mustCompilePrefiltered(`^\s*\$\[\[[^\]]*\]\]\s*$`)

// rulesMalformed reports whether GitLab rejects the rules: list. While it
// does, the guard rules don't judge it: an entry the author meant as a guard
// reads as no guard at all (#1589).
func rulesMalformed(rules *yaml.Node) bool {
	return len(malformedRuleEntries(rules)) > 0
}
