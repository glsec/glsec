// Copyright The glsec Authors
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"testing"

	"github.com/glsec/glsec/internal/finding"
	"github.com/glsec/glsec/internal/rule"
)

// A default: image is expanded in each job that runs with it, with that
// job's variables (#1647).
func TestDefaultImageUsesJobVariables(t *testing.T) {
	type want struct {
		sev  finding.Severity
		line int
	}
	for _, tc := range []struct {
		name string
		rule rule.Rule
		yaml string
		want []want
	}{
		{"GL007 job sets the variable", GL007, `
default:
  image: $BUILD_IMAGE
test:
  variables:
    BUILD_IMAGE: "node:22.11.0"
  script: [npm test]
`, []want{{finding.Warn, 3}}},
		{"GL007 no job sets the variable", GL007, `
default:
  image: $BUILD_IMAGE
test:
  script: [npm test]
`, []want{{finding.Error, 3}}},
		{"GL007 mixed", GL007, `
default:
  image: $BUILD_IMAGE
a:
  variables:
    BUILD_IMAGE: "node:22.11.0"
  script: [npm test]
b:
  script: [npm test]
c:
  script: [npm run lint]
`, []want{{finding.Error, 3}, {finding.Warn, 3}}},
		{"GL007 variable set through extends", GL007, `
default:
  image: $BUILD_IMAGE
.base:
  variables:
    BUILD_IMAGE: "node:22.11.0"
test:
  extends: .base
  script: [npm test]
`, []want{{finding.Warn, 3}}},
		{"GL007 no jobs", GL007, `
default:
  image: $BUILD_IMAGE
`, []want{{finding.Error, 3}}},
		// No job here runs with it, but jobs from included files may: the
		// default: value is still checked once, with the file's variables.
		{"GL007 own image and inherit false take no part", GL007, `
default:
  image: $BUILD_IMAGE
a:
  image: node:22.11.0
  script: [npm test]
b:
  inherit:
    default: false
  image: node:22.11.0
  script: [npm test]
`, []want{{finding.Error, 3}}},
		{"GL001 job tag", GL001, `
default:
  image: node:$NODE_TAG
test:
  variables:
    NODE_TAG: lts
  script: [npm test]
`, []want{{finding.Error, 3}}},
		{"GL001 job tag pinned", GL001, `
default:
  image: node:$NODE_TAG
test:
  variables:
    NODE_TAG: "22.11.0"
  script: [npm test]
`, nil},
		{"GL001 global tag", GL001, `
variables:
  NODE_TAG: lts
default:
  image: node:$NODE_TAG
test:
  script: [npm test]
`, []want{{finding.Error, 5}}},
		{"GL001 job overrides global tag", GL001, `
variables:
  NODE_TAG: lts
default:
  image: node:$NODE_TAG
test:
  variables:
    NODE_TAG: "22.11.0"
  script: [npm test]
`, nil},
		{"GL001 default services", GL001, `
default:
  services:
    - postgres:$PG_TAG
test:
  variables:
    PG_TAG: latest
  script: [make test]
`, []want{{finding.Error, 4}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := finding.Dedupe(checkRule(t, tc.rule, tc.yaml))
			if len(got) != len(tc.want) {
				t.Fatalf("want %v, got %v", tc.want, got)
			}
			for _, w := range tc.want {
				found := false
				for _, f := range got {
					if f.Severity == w.sev && f.Line == w.line {
						found = true
					}
				}
				if !found {
					t.Errorf("want a %s finding at line %d, got %v", w.sev, w.line, got)
				}
			}
		})
	}
}
