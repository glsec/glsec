// Copyright The glsec Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"embed"
	"strings"

	"gopkg.in/yaml.v3"
)

// builtinTemplates holds copies of the GitLab CI/CD templates whose hidden
// jobs set keys rules need: id_tokens:, a deploy or publish script (#1580).
// A job that extends one of them is otherwise judged without what it
// inherits. The copies come from lib/gitlab/ci/templates in gitlab-org/gitlab
// (MIT); TemplateSource names the commit.
//
//go:embed templates
var builtinTemplates embed.FS

// TemplateSource is the gitlab-org/gitlab commit the embedded templates were
// copied from.
const TemplateSource = "b0d217382d72b3694ad9ed1be6b84bde54ae09fa"

// TemplateFilePrefix starts the File of a document read from an embedded
// template, so findings on its configuration say where it comes from.
const TemplateFilePrefix = "template:"

// BuiltinTemplate returns the embedded copy of a GitLab CI/CD template, by
// the name an include: template: entry gives it, or false when glsec has none.
func BuiltinTemplate(name string) ([]byte, bool) {
	name = strings.TrimSpace(name)
	if name == "" || strings.Contains(name, "..") || strings.HasPrefix(name, "/") {
		return nil, false
	}
	data, err := builtinTemplates.ReadFile("templates/" + name)
	if err != nil {
		return nil, false
	}
	return data, true
}

// TemplateIncludes returns the names of the GitLab CI/CD templates doc
// includes with include: template:, in order.
func TemplateIncludes(doc *yaml.Node) []string {
	if doc.Kind == yaml.DocumentNode && len(doc.Content) > 0 {
		doc = doc.Content[0]
	}
	var names []string
	for _, item := range IncludeItems(FindKey(doc, "include")) {
		if t := FindKey(item, "template"); t != nil && t.Kind == yaml.ScalarNode {
			names = append(names, t.Value)
		}
	}
	return names
}

// IsBuiltinTemplateInclude reports an include: entry naming a template glsec
// has a copy of, so its content is known.
func IsBuiltinTemplateInclude(item *yaml.Node) bool {
	t := FindKey(item, "template")
	if t == nil || t.Kind != yaml.ScalarNode {
		return false
	}
	_, ok := BuiltinTemplate(t.Value)
	return ok
}
