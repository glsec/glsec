// Copyright The glsec Authors
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"testing"

	"github.com/glsec/glsec/internal/finding"
	"github.com/glsec/glsec/internal/parser"
)

func findings067(t *testing.T, yaml string) []finding.Finding {
	t.Helper()
	doc, err := parser.Parse([]byte(yaml), "test.yml")
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}
	return GL067.Check(doc.Root, "test.yml")
}

func TestGL067_OverridePrefix(t *testing.T) {
	f := findings067(t, `
variables:
  SECURE_ANALYZERS_PREFIX: registry.attacker.example/analyzers
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for off-registry prefix, got %d", len(f))
	}
	if f[0].Severity != finding.Warn {
		t.Errorf("expected Warn severity, got %s", f[0].Severity)
	}
}

func TestGL067_DefaultRegistryPrefix_NoFinding(t *testing.T) {
	f := findings067(t, `
variables:
  SECURE_ANALYZERS_PREFIX: registry.gitlab.com/security-products
`)
	if len(f) != 0 {
		t.Errorf("expected no finding when prefix stays on registry.gitlab.com, got %d", len(f))
	}
}

func TestGL067_Unset_NoFinding(t *testing.T) {
	f := findings067(t, `
variables:
  FOO: bar
build:
  script: [make]
`)
	if len(f) != 0 {
		t.Errorf("expected no finding when SECURE_ANALYZERS_PREFIX is unset, got %d", len(f))
	}
}

func TestGL067_TemplateRegistryHostVariable_NoFinding(t *testing.T) {
	f := findings067(t, `
variables:
  SECURE_ANALYZERS_PREFIX: $CI_TEMPLATE_REGISTRY_HOST/security-products
`)
	if len(f) != 0 {
		t.Errorf("expected no finding for variable-driven host, got %d", len(f))
	}
}

func TestGL067_WholeVariableReference_NoFinding(t *testing.T) {
	f := findings067(t, `
variables:
  SECURE_ANALYZERS_PREFIX: $INTERNAL_PREFIX
`)
	if len(f) != 0 {
		t.Errorf("expected no finding for whole-variable reference, got %d", len(f))
	}
}

func TestGL067_AnalyzerImageOverride(t *testing.T) {
	f := findings067(t, `
variables:
  CS_ANALYZER_IMAGE: registry.attacker.example/container-scanning:7
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for off-registry analyzer image, got %d", len(f))
	}
}

func TestGL067_AnalyzerImageOnOfficialRegistry_NoFinding(t *testing.T) {
	f := findings067(t, `
variables:
  SAST_ANALYZER_IMAGE: registry.gitlab.com/security-products/semgrep:5
`)
	if len(f) != 0 {
		t.Errorf("expected no finding for analyzer image on registry.gitlab.com, got %d", len(f))
	}
}

func TestGL067_ExtendedForm(t *testing.T) {
	f := findings067(t, `
variables:
  SECURE_ANALYZERS_PREFIX:
    value: registry.attacker.example/analyzers
    description: internal mirror
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for extended-form override, got %d", len(f))
	}
}

func TestGL067_PerJobVariables(t *testing.T) {
	f := findings067(t, `
sast:
  variables:
    SECURE_ANALYZERS_PREFIX: registry.attacker.example/analyzers
  script: [/analyzer run]
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding in job variables, got %d", len(f))
	}
	if f[0].Job != "sast" {
		t.Errorf("expected job name 'sast', got %q", f[0].Job)
	}
}

func TestGL067_DefaultVariables(t *testing.T) {
	f := findings067(t, `
default:
  variables:
    SECURE_ANALYZERS_PREFIX: registry.attacker.example/analyzers
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding in default variables, got %d", len(f))
	}
}

func TestGL067_HTTPSchemePrefix(t *testing.T) {
	f := findings067(t, `
variables:
  SECURE_ANALYZERS_PREFIX: https://registry.attacker.example/analyzers
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for scheme-prefixed host, got %d", len(f))
	}
}

func TestGL067_NewAnalyzerImageVariables(t *testing.T) {
	for _, v := range []string{"SECRETS_ANALYZER_IMAGE", "GSS_ANALYZER_IMAGE", "CS_SCANNER_IMAGE"} {
		t.Run(v, func(t *testing.T) {
			f := findings067(t, `
include:
  - template: Jobs/Secret-Detection.gitlab-ci.yml
variables:
  `+v+`: "evil.example.com/x/scanner:1"
`)
			if len(f) != 1 {
				t.Fatalf("expected 1 finding, got %d: %v", len(f), f)
			}
		})
	}
}

func TestGL067_TemplateDefaults_NoFinding(t *testing.T) {
	f := findings067(t, `
variables:
  SECRETS_ANALYZER_IMAGE: "$SECURE_ANALYZERS_PREFIX/secrets:$SECRETS_ANALYZER_VERSION$SECRET_DETECTION_IMAGE_SUFFIX"
  GSS_ANALYZER_IMAGE: "$GSS_IMAGE"
  CS_SCANNER_IMAGE: "registry.gitlab.com/gitlab-org/security-products/analyzers/multiple-container-scanner:0"
`)
	if len(f) != 0 {
		t.Errorf("expected no finding for template defaults, got %v", f)
	}
}

func TestGL067_ImageInputs(t *testing.T) {
	for _, tc := range []struct {
		name, yaml string
		want       int
	}{
		{"ds v2 template prefix", `
include:
  - template: Jobs/Dependency-Scanning.v2.gitlab-ci.yml
    inputs:
      analyzer_image_prefix: "evil.example.com/x"
`, 1},
		{"ds v2 template resolution images", `
include:
  - template: Jobs/Dependency-Scanning.v2.gitlab-ci.yml
    inputs:
      maven_resolution_image: "evil.example.com/x/maven:1"
      python_resolution_image: "evil.example.com/x/python:1"
      gradle_resolution_image: "evil.example.com/x/gradle:1"
`, 3},
		{"secret detection component", `
include:
  - component: $CI_SERVER_FQDN/components/secret-detection/secret-detection@2
    inputs:
      image_prefix: "evil.example.com/x"
`, 1},
		{"sast component on gitlab.com", `
include:
  - component: gitlab.com/components/sast/sast@3
    inputs:
      image_prefix: "evil.example.com/x"
`, 1},
		{"iac sast component", `
include:
  - component: ${CI_SERVER_FQDN}/components/sast/iac-sast@3
    inputs:
      image_prefix: "evil.example.com/x"
`, 1},
		{"container scanning component", `
include:
  - component: $CI_SERVER_HOST/components/container-scanning/container-scanning@6
    inputs:
      analyzer_image: "evil.example.com/x/cs:8"
      cs_image: "evil.example.com/app:1"
`, 1},
		{"dependency scanning component", `
include:
  - component: gitlab.com/components/dependency-scanning/main@0
    inputs:
      analyzer_image_prefix: "evil.example.com/x"
      python_resolution_image: "evil.example.com/x/python:1"
`, 2},
		{"child pipeline include", `
child:
  trigger:
    include:
      - component: gitlab.com/components/secret-detection/secret-detection@2
        inputs:
          image_prefix: "evil.example.com/x"
`, 1},
		{"gitlab registry values", `
include:
  - template: Jobs/Dependency-Scanning.v2.gitlab-ci.yml
    inputs:
      analyzer_image_prefix: "registry.gitlab.com/security-products"
      maven_resolution_image: "$CI_TEMPLATE_REGISTRY_HOST/security-products/dependency-resolution/ubi9/openjdk-21:1"
      python_resolution_image: "$MY_PYTHON_IMAGE"
  - component: $CI_SERVER_FQDN/components/secret-detection/secret-detection@2
    inputs:
      image_prefix: "$SECURE_ANALYZERS_PREFIX"
`, 0},
		{"same component name on another host", `
include:
  - component: gitlab.example.com/components/secret-detection/secret-detection@2
    inputs:
      image_prefix: "evil.example.com/x"
`, 0},
		{"other template inputs", `
include:
  - template: Jobs/Secret-Detection.gitlab-ci.yml
    inputs:
      image_prefix: "evil.example.com/x"
`, 0},
		{"unrelated input", `
include:
  - component: gitlab.com/components/sast/sast@3
    inputs:
      stage: "evil.example.com/x"
`, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if f := findings067(t, tc.yaml); len(f) != tc.want {
				t.Errorf("expected %d findings, got %d: %v", tc.want, len(f), f)
			}
		})
	}
}

func TestGL067_ChildIncludeJob(t *testing.T) {
	f := findings067(t, `
child:
  trigger:
    include:
      - component: gitlab.com/components/secret-detection/secret-detection@2
        inputs:
          image_prefix: "evil.example.com/x"
`)
	if len(f) != 1 || f[0].Job != "child" {
		t.Fatalf("expected 1 finding on job child, got %v", f)
	}
}
