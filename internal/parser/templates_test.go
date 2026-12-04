// Copyright The glsec Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"io/fs"
	"strings"
	"testing"
)

func TestBuiltinTemplate(t *testing.T) {
	for _, name := range []string{"Artifact-Central/Login.gitlab-ci.yml", "Jobs/Deploy.gitlab-ci.yml", "Terraform-Module.gitlab-ci.yml", "Terraform/Module-Base.gitlab-ci.yml"} {
		if _, ok := BuiltinTemplate(name); !ok {
			t.Errorf("%s: no embedded copy", name)
		}
	}
	for _, name := range []string{"", "Example/Unknown.gitlab-ci.yml", "../templates.go", "/etc/passwd", "Jobs/../Jobs/Deploy.gitlab-ci.yml", "Jobs"} {
		if _, ok := BuiltinTemplate(name); ok {
			t.Errorf("%q: want no template", name)
		}
	}
}

// Every embedded copy parses, so a template never fails a scan.
func TestBuiltinTemplatesParse(t *testing.T) {
	err := fs.WalkDir(builtinTemplates, "templates", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if !strings.HasSuffix(path, ".gitlab-ci.yml") {
			t.Errorf("%s: not a template", path)
			return nil
		}
		data, _ := builtinTemplates.ReadFile(path)
		if _, err := Parse(data, path); err != nil {
			t.Errorf("%s: %v", path, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestTemplateIncludes(t *testing.T) {
	doc, err := Parse([]byte("include:\n  - local: a.yml\n  - template: Jobs/Deploy.gitlab-ci.yml\n  - template: Example/Unknown.gitlab-ci.yml\n"), "x.yml")
	if err != nil {
		t.Fatal(err)
	}
	got := TemplateIncludes(doc.Root)
	if len(got) != 2 || got[0] != "Jobs/Deploy.gitlab-ci.yml" || got[1] != "Example/Unknown.gitlab-ci.yml" {
		t.Errorf("got %v", got)
	}
}

func TestIsBuiltinTemplateInclude(t *testing.T) {
	for src, want := range map[string]bool{
		"template: Jobs/Deploy.gitlab-ci.yml\n":     true,
		"template: Example/Unknown.gitlab-ci.yml\n": false,
		"template: [Jobs/Deploy.gitlab-ci.yml]\n":   false,
		"local: Jobs/Deploy.gitlab-ci.yml\n":        false,
	} {
		doc, err := Parse([]byte(src), "x.yml")
		if err != nil {
			t.Fatal(err)
		}
		if got := IsBuiltinTemplateInclude(doc.MappingNode()); got != want {
			t.Errorf("IsBuiltinTemplateInclude(%q) = %v, want %v", src, got, want)
		}
	}
}
