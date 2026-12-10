// Copyright The glsec Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

type Document struct {
	Root *yaml.Node
	File string
	// Spec is the `spec:` header of a multi-document file (input
	// declarations, then the body), or nil. Root then points at the body:
	// the last document, the one GitLab runs.
	Spec *yaml.Node
	// IgnoredDocuments holds the start lines of documents between the spec:
	// header and the body. GitLab ignores them, and so does glsec (#908).
	IgnoredDocuments []int
	// ComponentTemplate reports whether the file is a GitLab CI/CD component
	// template or an included file with a `spec:` header. Such a file is a
	// fragment, so rules that reason about a whole pipeline do not apply to it.
	// A root .gitlab-ci.yml with a `spec:` header declares pipeline inputs and
	// is still a whole pipeline.
	ComponentTemplate bool
	// IncludedBy is set when the file was scanned because a pipeline pulls it
	// in with `include: local` (#810): the pipeline's root document. The file
	// is a fragment of that pipeline, like a component template.
	IncludedBy *Document
	// LockedByParent is set on a child pipeline every trigger job of which
	// holds a resource_group lock until the child finishes (resource_group
	// plus trigger:strategy), so all of its jobs run under that lock (#1483).
	LockedByParent bool
	// Child is set on a child pipeline, a file started by a trigger job's
	// trigger: include: (#1502). Its pipeline source is always
	// parent_pipeline.
	Child bool
	// MergeRequestParent is set on a child pipeline, and on the files it
	// includes, when a trigger job can start it from a merge request pipeline
	// and no pipeline other than a child one uses the file (#1586).
	MergeRequestParent bool
	// ProtectedByParent is set when every trigger job that starts this child
	// pipeline, or every include: entry that pulls this file in through
	// rules:, runs on protected refs only, directly or because the file it is
	// in is protected that way (#1502).
	ProtectedByParent bool
	// RestrictedByInclude is set on a file every include: entry pulling it in
	// has rules: that keep it off arbitrary branches and merge requests
	// through a condition glsec doesn't read as any branch, such as a
	// pipeline source or a project's own variable (#1531), directly or
	// because the including file is restricted or protected that way.
	RestrictedByInclude bool
	// contextFiles are the other files WithContext took nodes from.
	contextFiles []contextFile
	// Includes lists the files this file pulls in with `include: local`, in
	// the order of its include: list. A file several files include is listed
	// in each of them; MergeOrder sorts that out.
	Includes []*Document
	// DuplicateKeys lists the keys the parser removed because the same
	// mapping has them again later, in the spec: header and the body.
	DuplicateKeys []DuplicateKey
	// Source is the content the document was parsed from. Whatever needs the
	// raw text reads it here rather than the file again, which for stdin
	// input doesn't exist or holds something else (#833).
	Source []byte
}

func ParseFile(path string) (*Document, error) {
	data, err := ReadFile(path)
	if err != nil {
		// The error already names the file.
		return nil, err
	}
	return Parse(data, path)
}

func Parse(data []byte, file string) (*Document, error) {
	// Decode every document, not just the first: a CI/CD component template is a
	// two-document stream (`spec:` inputs, then the template body).
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var docs []*yaml.Node
	for {
		var n yaml.Node
		err := dec.Decode(&n)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			// GitLab loads the first YAML document and never reads what follows
			// a `...` end-of-document marker; once we have a usable document, a
			// later decode error is that ignored trailing content, not a broken
			// configuration (#1127).
			if anyNonEmptyDoc(docs) {
				break
			}
			return nil, fmt.Errorf("parse %s: %w", file, err)
		}
		if n.Kind != 0 {
			docs = append(docs, &n)
		}
	}
	if len(docs) == 0 {
		return nil, fmt.Errorf("%s: empty document", file)
	}
	src := newSourceLines(data)
	for _, d := range docs {
		recordScalarLines(d, src)
	}

	// GitLab uses the first non-empty document; an empty leading document
	// (a stream that opens with `--- ---`) is skipped, not the configuration
	// (#1127). The spec:-header path below overrides this for components.
	doc := &Document{Root: firstNonEmptyDoc(docs), File: file, Source: data}
	if len(docs) > 1 && hasSpecHeader(docs[0]) {
		doc.Spec = docs[0]
		doc.Root = docs[len(docs)-1]
		for _, d := range docs[1 : len(docs)-1] {
			doc.IgnoredDocuments = append(doc.IgnoredDocuments, documentLine(d))
		}
		doc.ComponentTemplate = !isRootPipelineFile(file)
	}
	for _, d := range CollapseDuplicateKeys(doc.Spec) {
		d.Job = ""
		doc.DuplicateKeys = append(doc.DuplicateKeys, d)
	}
	doc.DuplicateKeys = append(doc.DuplicateKeys, CollapseDuplicateKeys(doc.Root)...)
	doc.DuplicateKeys = append(doc.DuplicateKeys, ExpandAliases(doc.Root)...)
	for _, d := range ExpandAliases(doc.Spec) {
		d.Job = ""
		doc.DuplicateKeys = append(doc.DuplicateKeys, d)
	}
	ResolveReferences(doc.Root)
	markKeywordJobs(doc.Root)
	NormalizeScripts(doc.Root)
	return doc, nil
}

// docIsEmpty reports whether a decoded document carries no configuration — an
// empty document or one holding only a null, as a stream that opens or closes
// with a bare `---` produces. GitLab skips such documents (#1127).
func docIsEmpty(d *yaml.Node) bool {
	if d.Kind == yaml.DocumentNode {
		if len(d.Content) == 0 {
			return true
		}
		d = d.Content[0]
	}
	return d == nil || d.Kind == 0 || (d.Kind == yaml.ScalarNode && d.Tag == "!!null")
}

// firstNonEmptyDoc returns the first document that carries configuration,
// skipping empty leading documents; if every document is empty it returns the
// first, so validation reports the missing top-level mapping (#1127).
func firstNonEmptyDoc(docs []*yaml.Node) *yaml.Node {
	for _, d := range docs {
		if !docIsEmpty(d) {
			return d
		}
	}
	return docs[0]
}

// anyNonEmptyDoc reports whether the stream has yielded a usable document yet.
func anyNonEmptyDoc(docs []*yaml.Node) bool {
	for _, d := range docs {
		if !docIsEmpty(d) {
			return true
		}
	}
	return false
}

// documentLine returns the line a document's content starts on.
func documentLine(d *yaml.Node) int {
	if d.Kind == yaml.DocumentNode && len(d.Content) > 0 {
		return d.Content[0].Line
	}
	return d.Line
}

// isRootPipelineFile reports whether file is named like a project's root CI
// configuration, the only place GitLab accepts pipeline-level `spec:inputs`.
// Unnamed stdin input counts as one (#833).
func isRootPipelineFile(file string) bool {
	if file == StdinName {
		return true
	}
	base := filepath.Base(file)
	return base == ".gitlab-ci.yml" || base == ".gitlab-ci.yaml"
}

// hasSpecHeader reports whether a document is a `spec:` header. Only the key
// matters; its contents are input declarations, not CI configuration.
func hasSpecHeader(doc *yaml.Node) bool {
	mapping := Unwrap(doc)
	if mapping.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == "spec" {
			return true
		}
	}
	return false
}

// keywordJobTag marks the key of a top-level default: or workflow: that
// holds script:, run: or trigger:. GitLab makes such a mapping a job of that
// name, and it no longer sets defaults or workflow rules (#937): EachJob
// visits it, FindKey and FindKeyNode skip it.
const keywordJobTag = "!glsec/keyword-job"

func markKeywordJobs(doc *yaml.Node) {
	top := Unwrap(doc)
	if top.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(top.Content); i += 2 {
		key, val := top.Content[i], top.Content[i+1]
		if (key.Value == "default" || key.Value == "workflow") && val.Kind == yaml.MappingNode &&
			(FindKey(val, "script") != nil || FindKey(val, "run") != nil || FindKey(val, "trigger") != nil) {
			key.Tag = keywordJobTag
		}
	}
}

// IsKeywordJob reports whether key is a top-level default: or workflow:
// that GitLab runs as a job (#937).
func IsKeywordJob(key *yaml.Node) bool {
	return key.Tag == keywordJobTag
}

// MappingNode returns the top-level mapping node of the document.
func (d *Document) MappingNode() *yaml.Node {
	if d.Root.Kind == yaml.DocumentNode && len(d.Root.Content) > 0 {
		return d.Root.Content[0]
	}
	return d.Root
}

// FindKey returns the value node for a key in a MappingNode, or nil if not found.
func FindKey(node *yaml.Node, key string) *yaml.Node {
	if node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key && node.Content[i].Tag != keywordJobTag {
			return node.Content[i+1]
		}
	}
	return nil
}

// FindKeyNode returns both the key and value nodes for a given key.
func FindKeyNode(node *yaml.Node, key string) (keyNode, valueNode *yaml.Node) {
	if node.Kind != yaml.MappingNode {
		return nil, nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key && node.Content[i].Tag != keywordJobTag {
			return node.Content[i], node.Content[i+1]
		}
	}
	return nil, nil
}

// Unwrap returns the first content node of a DocumentNode, or the node itself.
func Unwrap(node *yaml.Node) *yaml.Node {
	if node.Kind == yaml.DocumentNode && len(node.Content) > 0 {
		return node.Content[0]
	}
	return node
}

// ScalarContentLine returns the source line to report for the i-th line of a
// scalar node's value. A literal block ("|") keeps its lines one to one,
// starting on the line after the indicator. A folded block (">") and a plain or
// quoted scalar join source lines and turn blank lines into line breaks; Parse
// records where their lines came from (#753). Where it couldn't, for a quoted
// scalar with an escape or a node built after parsing, every line is reported
// where the content starts: the line after ">", or the scalar's own line. Use
// ScalarLineExact to tell the two apart.
func ScalarContentLine(node *yaml.Node, i int) int {
	if node.Style&yaml.LiteralStyle != 0 {
		return node.Line + 1 + i
	}
	return ScalarOffsetLine(node, lineOffset(node.Value, i))
}

// lineOffset returns the offset of the i-th line of s.
func lineOffset(s string, i int) int {
	off := 0
	for ; i > 0; i-- {
		n := strings.IndexByte(s[off:], '\n')
		if n < 0 {
			return len(s)
		}
		off += n + 1
	}
	return off
}

// ScalarLineExact reports whether ScalarContentLine gives the exact source line
// of the i-th value line: always for a literal block, and for the first line
// of any other scalar.
func ScalarLineExact(node *yaml.Node, i int) bool {
	return i == 0 || node.Style&yaml.LiteralStyle != 0 || loadScalarLines(node) != nil
}

// reservedKeys are top-level GitLab CI keys that are configuration, not job definitions.
var reservedKeys = map[string]bool{
	"stages":        true,
	"variables":     true,
	"default":       true,
	"workflow":      true,
	"include":       true,
	"image":         true,
	"services":      true,
	"cache":         true,
	"before_script": true,
	"after_script":  true,
}

// RunStepScripts returns the inline script scalar of each step in a job's run:
// sequence. run: is the CI/CD Steps alternative to script: and is mutually
// exclusive with it, so without this a job that uses it has no script content
// at all from the scanner's point of view. A step carries either an inline
// script string or a step:/func: reference to remote code; only the former
// holds shell text to scan.
func RunStepScripts(job *yaml.Node) []*yaml.Node {
	run := FindKey(job, "run")
	if run == nil || run.Kind != yaml.SequenceNode {
		return nil
	}
	var scripts []*yaml.Node
	for _, step := range run.Content {
		if step.Kind != yaml.MappingNode {
			continue
		}
		if script := FindKey(step, "script"); script != nil && script.Kind == yaml.ScalarNode {
			scripts = append(scripts, script)
		}
	}
	return scripts
}

// RunStepBlocks wraps each script from RunStepScripts in a single-item sequence
// node, so callers that process script *sequences* need no special case for the
// scalar shape a step uses. Each step is a separate shell invocation, so each
// gets its own block rather than being pooled. Findings report the wrapped
// scalar's own position, never the wrapper's.
func RunStepBlocks(job *yaml.Node) []*yaml.Node {
	scripts := RunStepScripts(job)
	blocks := make([]*yaml.Node, 0, len(scripts))
	for _, script := range scripts {
		blocks = append(blocks, &yaml.Node{Kind: yaml.SequenceNode, Content: []*yaml.Node{script}})
	}
	return blocks
}

// CountJobs returns the number of job definitions in the document.
func CountJobs(doc *yaml.Node) int {
	n := 0
	EachJob(doc, func(*yaml.Node, *yaml.Node) { n++ })
	return n
}

// EachJob calls fn for each job definition in the document.
func EachJob(doc *yaml.Node, fn func(name *yaml.Node, job *yaml.Node)) {
	mapping := doc
	if doc.Kind == yaml.DocumentNode && len(doc.Content) > 0 {
		mapping = doc.Content[0]
	}
	if mapping.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		key := mapping.Content[i]
		val := mapping.Content[i+1]
		if (reservedKeys[key.Value] && !IsKeywordJob(key)) || val.Kind != yaml.MappingNode {
			continue
		}
		fn(key, val)
	}
}
