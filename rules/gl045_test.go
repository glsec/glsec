// Copyright The glsec Authors
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"testing"

	"github.com/glsec/glsec/internal/finding"
	"github.com/glsec/glsec/internal/parser"
)

func findings045(t *testing.T, yaml string) []finding.Finding {
	t.Helper()
	doc, err := parser.Parse([]byte(yaml), "test.yml")
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}
	return GL045.Check(doc.Root, "test.yml")
}

func TestGL045_ReleaseDeployBoundary(t *testing.T) {
	// Deployments and internal own-registry :latest pushes are not signable
	// consumer releases; versioned pushes still are (#1376).
	for _, tc := range []struct {
		name, yaml string
		want       int
	}{
		{"deploy with docker compose up", "deploy_prod:\n  stage: deploy\n  environment: prod\n  when: manual\n  script:\n    - docker push $CI_REGISTRY_IMAGE:release\n    - docker compose -f prod.yml up -d\n", 0},
		{"deploy with kubectl apply", "k8s:\n  stage: deploy\n  environment: production\n  script:\n    - docker push $CI_REGISTRY_IMAGE:$CI_COMMIT_SHA\n    - kubectl apply -f k8s/\n", 0},
		{"deploy with helm upgrade", "rollout:\n  stage: deploy\n  script:\n    - helm push chart.tgz oci://reg\n    - helm upgrade --install app ./chart\n", 0},
		{"own-registry latest push", "push-latest:\n  stage: release\n  script:\n    - docker push $CI_REGISTRY_IMAGE:latest\n", 0},
		{"own-registry versioned push still a release", "release:\n  stage: release\n  script:\n    - docker push $CI_REGISTRY_IMAGE:$CI_COMMIT_TAG\n", 1},
		{"external versioned release", "release:\n  stage: release\n  script:\n    - docker push myorg/app:$CI_COMMIT_TAG\n", 1},
		{"external latest is still a consumer release", "publish:\n  stage: release\n  script:\n    - docker push myorg/app:latest\n", 1},
		{"compose config is not a deploy", "release:\n  stage: release\n  script:\n    - docker push myorg/app:$CI_COMMIT_TAG\n    - docker compose config\n", 1},
		{"setup is not a deploy (word boundary)", "release:\n  stage: release\n  script:\n    - make setup\n    - docker push myorg/app:$CI_COMMIT_TAG\n", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if f := findings045(t, tc.yaml); len(f) != tc.want {
				t.Errorf("got %d findings, want %d: %+v", len(f), tc.want, f)
			}
		})
	}
}

func TestGL045_DockerPushWithoutSigning(t *testing.T) {
	f := findings045(t, `
publish:
  stage: release
  script:
    - docker build -t registry.example.com/app:$CI_COMMIT_TAG .
    - docker push registry.example.com/app:$CI_COMMIT_TAG
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(f))
	}
	if f[0].Severity != finding.Warn {
		t.Errorf("expected Warn severity")
	}
}

func TestGL045_DockerPushWithCosignNoFinding(t *testing.T) {
	f := findings045(t, `
publish:
  stage: release
  script:
    - docker push registry.example.com/app:$CI_COMMIT_TAG
    - cosign sign --key $COSIGN_KEY registry.example.com/app:$CI_COMMIT_TAG
`)
	if len(f) != 0 {
		t.Fatalf("expected no findings when cosign sign present, got %d", len(f))
	}
}

func TestGL045_DockerPushWithGPGNoFinding(t *testing.T) {
	f := findings045(t, `
publish:
  stage: release
  script:
    - docker push registry.example.com/app:$CI_COMMIT_TAG
    - gpg --detach-sign dist/app.tar.gz
`)
	if len(f) != 0 {
		t.Fatalf("expected no findings when gpg --detach-sign present, got %d", len(f))
	}
}

func TestGL045_NpmPublishWithoutSigning(t *testing.T) {
	f := findings045(t, `
release-npm:
  script:
    - npm publish
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for npm publish without signing, got %d", len(f))
	}
}

func TestGL045_CargoPublishWithoutSigning(t *testing.T) {
	f := findings045(t, `
publish-crate:
  stage: publish
  script:
    - cargo publish
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for cargo publish without signing, got %d", len(f))
	}
}

func TestGL045_GoreleaserWithoutSigning(t *testing.T) {
	f := findings045(t, `
release:
  script:
    - goreleaser release --clean
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for goreleaser release without signing, got %d", len(f))
	}
}

func TestGL045_TwineUploadWithoutSigning(t *testing.T) {
	f := findings045(t, `
upload-pypi:
  stage: upload
  script:
    - twine upload dist/*
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for twine upload without signing, got %d", len(f))
	}
}

func TestGL045_NotationSignNoFinding(t *testing.T) {
	f := findings045(t, `
publish:
  stage: release
  script:
    - docker push registry.example.com/app:$CI_COMMIT_TAG
    - notation sign registry.example.com/app:$CI_COMMIT_TAG
`)
	if len(f) != 0 {
		t.Fatalf("expected no findings when notation sign present, got %d", len(f))
	}
}

func TestGL045_SigningInBeforeScriptNoFinding(t *testing.T) {
	f := findings045(t, `
publish:
  stage: release
  before_script:
    - cosign sign --key $COSIGN_KEY registry.example.com/app:$CI_COMMIT_TAG
  script:
    - docker push registry.example.com/app:$CI_COMMIT_TAG
`)
	if len(f) != 0 {
		t.Fatalf("expected no findings when signing in before_script, got %d", len(f))
	}
}

func TestGL045_NonReleaseJobNoFinding(t *testing.T) {
	f := findings045(t, `
build:
  stage: build
  script:
    - docker build -t myapp .
    - docker push registry.internal/myapp:latest
`)
	if len(f) != 0 {
		t.Fatalf("expected no findings for non-release job, got %d", len(f))
	}
}

func TestGL045_NoPushCommandNoFinding(t *testing.T) {
	f := findings045(t, `
release:
  script:
    - make build
    - ./create-release.sh
`)
	if len(f) != 0 {
		t.Fatalf("expected no findings without push command, got %d", len(f))
	}
}

func TestGL045_StageNameMatchNoFinding(t *testing.T) {
	f := findings045(t, `
build-image:
  stage: release
  script:
    - docker push registry.example.com/app:$CI_COMMIT_TAG
    - cosign sign --key $COSIGN_KEY registry.example.com/app:$CI_COMMIT_TAG
`)
	if len(f) != 0 {
		t.Fatalf("expected no findings when job matches via stage and has signing, got %d", len(f))
	}
}

func TestGL045_HelmPushWithoutSigning(t *testing.T) {
	f := findings045(t, `
publish-chart:
  stage: release
  script:
    - helm push mychart-1.0.0.tgz oci://registry.example.com/charts
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for helm push without signing, got %d", len(f))
	}
}

// Per-MR preview pushes and moving ref-slug tags are ephemeral/internal, not
// consumer releases, so a missing signing step is not a finding; tagged or
// versioned releases still are (#1100).
func TestGL045_MRPreviewAndRefSlugNotRelease(t *testing.T) {
	for _, tc := range []struct {
		name, yaml string
		want       int
	}{
		{"mr-scoped environment", `
p:
  environment: { name: "mr/$CI_MERGE_REQUEST_IID" }
  script:
    - docker push $CI_REGISTRY_IMAGE:mr-$CI_MERGE_REQUEST_IID
`, 0},
		{"mr tag docker push", `
p:
  stage: release
  script:
    - docker push $CI_REGISTRY_IMAGE:mr-$CI_MERGE_REQUEST_IID
`, 0},
		{"npm publish mr tag", `
p:
  stage: release
  script:
    - npm publish --tag mr-$CI_MERGE_REQUEST_IID
`, 0},
		{"ref-slug tag", `
p:
  stage: release
  script:
    - docker push $CI_REGISTRY_IMAGE:$CI_COMMIT_REF_SLUG
`, 0},
		{"tagged release still flagged", `
p:
  stage: release
  script:
    - docker push $CI_REGISTRY_IMAGE:$CI_COMMIT_TAG
`, 1},
		{"twine upload still flagged", `
p:
  stage: release
  script:
    - twine upload dist/*
`, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if f := findings045(t, tc.yaml); len(f) != tc.want {
				t.Errorf("got %d findings, want %d: %+v", len(f), tc.want, f)
			}
		})
	}
}

func TestGL045_LongAndBuildPushForms(t *testing.T) {
	for _, cmd := range []string{
		"docker image push registry.example.com/app:1.0",
		"docker buildx build --push -t registry.example.com/app:1.0 .",
		"docker build --output type=registry -t registry.example.com/app:1.0 .",
	} {
		if f := findings045(t, "release:\n  stage: release\n  script:\n    - "+cmd+"\n"); len(f) != 1 {
			t.Errorf("%s: want 1 finding, got %d", cmd, len(f))
		}
	}
	if f := findings045(t, "release:\n  stage: release\n  script:\n    - docker buildx build --load -t app:1.0 .\n"); len(f) != 0 {
		t.Errorf("build without push: want no finding, got %d", len(f))
	}
}

func TestGL045_OCIPushTools(t *testing.T) {
	for _, cmd := range []string{
		"podman push registry.example.com/app:1.0",
		"podman image push registry.example.com/app:1.0",
		"buildah push app registry.example.com/app:1.0",
		"nerdctl push registry.example.com/app:1.0",
		"skopeo copy docker-archive:app.tar docker://registry.example.com/app:1.0",
		"skopeo --insecure-policy copy oci:out docker://registry.example.com/app:1.0",
		"skopeo copy docker://src.example.com/app:1.0 \"docker://registry.example.com/app:1.0\"",
		"crane push app.tar registry.example.com/app:1.0",
		"crane copy src.example.com/app:1.0 registry.example.com/app:1.0",
		"crane cp src.example.com/app:1.0 registry.example.com/app:1.0",
		"crane tag registry.example.com/app:build 1.0",
		"crane mutate src.example.com/app:1.0 --label x=y -t registry.example.com/app:1.0",
		"crane append -b base -f layer.tar --tag registry.example.com/app:1.0",
	} {
		if f := findings045(t, "release:\n  stage: release\n  script:\n    - "+cmd+"\n"); len(f) != 1 {
			t.Errorf("%s: want 1 finding, got %d", cmd, len(f))
		}
	}
	for _, cmd := range []string{
		"crane mutate src.example.com/app:1.0 --label x=y",
		"crane append -b base -f layer.tar",
		"crane pull registry.example.com/app:1.0 app.tar",
		"skopeo copy docker://registry.example.com/app:1.0 oci:out",
		"skopeo copy docker://registry.example.com/app:1.0 docker-archive:app.tar",
		"skopeo inspect docker://registry.example.com/app:1.0",
		"podman push --sign-by release@example.com registry.example.com/app:1.0",
		"podman push --sign-by-sigstore=sigstore.yaml registry.example.com/app:1.0",
		"buildah push --sign-by release@example.com app registry.example.com/app:1.0",
		"skopeo copy --sign-by-sigstore-private-key key.pem oci:out docker://registry.example.com/app:1.0",
	} {
		if f := findings045(t, "release:\n  stage: release\n  script:\n    - "+cmd+"\n"); len(f) != 0 {
			t.Errorf("%s: want no finding, got %d", cmd, len(f))
		}
	}
}

func TestGL045_IndirectTargetsAndDisabledJobs(t *testing.T) {
	// Classes from the 1.30.0 release sample: a push target held in a
	// variable and a job that rules: disable.
	for _, tc := range []struct {
		name, yaml string
		want       int
		job        string
	}{
		{"own-registry latest through a variable", "release:\n  stage: release\n  variables:\n    T: \"$CI_REGISTRY_IMAGE/x:latest\"\n  script:\n    - buildah push $T\n", 0, ""},
		{"own-registry latest through a file variable", "variables:\n  T: $CI_REGISTRY_IMAGE:latest\nrelease:\n  stage: release\n  script:\n    - docker push $T\n", 0, ""},
		{"branch slug through a variable", "release:\n  stage: release\n  variables:\n    T: \"reg.example.com/app:$CI_COMMIT_REF_SLUG\"\n  script:\n    - docker push $T\n", 0, ""},
		{"versioned own-registry push through a variable", "release:\n  stage: release\n  variables:\n    T: \"$CI_REGISTRY_IMAGE:$CI_COMMIT_TAG\"\n  script:\n    - docker push $T\n", 1, "release"},
		{"external latest through a variable", "release:\n  stage: release\n  variables:\n    T: myorg/app:latest\n  script:\n    - docker push $T\n", 1, "release"},
		{"own registry overridden in variables:", "variables:\n  CI_REGISTRY_IMAGE: registry.gitlab.com/g/p\nrelease:\n  stage: release\n  script:\n    - docker push $CI_REGISTRY_IMAGE:latest\n", 0, ""},
		{"rules: variables set the tag-only target", "variables:\n  IMG: $CI_REGISTRY_IMAGE:$CI_COMMIT_REF_SLUG\nrelease:\n  stage: publish\n  rules:\n    - if: $CI_COMMIT_TAG\n      variables:\n        IMG: $CI_REGISTRY_IMAGE:$CI_COMMIT_TAG\n  script:\n    - docker push \"$IMG\"\n", 1, "release"},
		{"tag-only job pushing the ref name", "release:\n  stage: publish\n  variables:\n    REF: app:${CI_COMMIT_REF_NAME}\n  script:\n    - docker push docker.io/org/${REF}\n  rules:\n    - if: '$CI_COMMIT_TAG'\n", 1, "release"},
		{"only: tags job pushing the ref slug", "release:\n  stage: publish\n  only: [tags]\n  script:\n    - docker push org/app:$CI_COMMIT_REF_SLUG\n", 1, "release"},
		{"branch job pushing the ref slug", "release:\n  stage: publish\n  rules:\n    - if: $CI_COMMIT_BRANCH\n  script:\n    - docker push org/app:$CI_COMMIT_REF_SLUG\n", 0, ""},
		{"tag-only job pushing an MR preview", "release:\n  stage: publish\n  rules:\n    - if: $CI_COMMIT_TAG\n  script:\n    - docker push org/app:mr-$CI_MERGE_REQUEST_IID\n", 0, ""},
		{"versioned target inherited through extends", "variables:\n  IMG: $CI_REGISTRY_IMAGE:latest\n.v:\n  variables:\n    IMG: $CI_REGISTRY_IMAGE/x:$VERSION\nrelease:\n  extends: .v\n  stage: release\n  script:\n    - docker push $IMG\n", 1, "release"},
		{"disabled by rules", "release:\n  stage: release\n  script:\n    - docker buildx bake ci --push\n  rules:\n    - when: never\n", 0, ""},
		{"disabled through the template's rules", ".off:\n  rules:\n    - when: never\nrelease:\n  extends: .off\n  stage: release\n  script:\n    - docker push reg.example.com/app:$CI_COMMIT_TAG\n", 0, ""},
		{"skopeo copy of a branch build to an external latest", "release:\n  stage: release\n  variables:\n    SRC: $CI_REGISTRY_IMAGE:$CI_COMMIT_REF_SLUG\n    DST: ext.example.com/app:latest\n  script:\n    - skopeo copy --all docker://$SRC docker://$DST\n", 1, "release"},
		{"skopeo copy to a branch tag", "release:\n  stage: release\n  script:\n    - skopeo copy docker://reg.example.com/a:1 docker://reg.example.com/a:$CI_COMMIT_REF_SLUG\n", 0, ""},
		{"rules with a runnable entry", "release:\n  stage: release\n  script:\n    - docker push reg.example.com/app:$CI_COMMIT_TAG\n  rules:\n    - if: $CI_COMMIT_TAG\n    - when: never\n", 1, "release"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := findings045(t, tc.yaml)
			if len(f) != tc.want {
				t.Fatalf("got %d findings, want %d: %+v", len(f), tc.want, f)
			}
			if tc.want == 1 && f[0].Job != tc.job {
				t.Errorf("job = %q, want %q", f[0].Job, tc.job)
			}
		})
	}
}

// Release sample of 1.31.0: crane tag's separate tag argument, kubectl global
// flags before the subcommand, and signing in a later job that needs the push.
func TestGL045_ReleaseSample131(t *testing.T) {
	for _, tc := range []struct {
		name, yaml string
		want       int
	}{
		{"crane tag own registry latest", "release:\n  stage: release\n  script:\n    - crane tag $CI_REGISTRY_IMAGE/app:$CI_COMMIT_SHA latest\n", 0},
		{"crane tag branch slug", "release:\n  stage: release\n  script:\n    - crane tag $CI_REGISTRY_IMAGE/app:$CI_COMMIT_SHA $CI_COMMIT_REF_SLUG\n", 0},
		{"crane tag version", "release:\n  stage: release\n  script:\n    - crane tag docker.io/acme/app:$CI_COMMIT_SHA v1.2.3\n", 1},
		{"crane copy to external latest", "release:\n  stage: release\n  script:\n    - crane copy $CI_REGISTRY_IMAGE:$CI_COMMIT_REF_SLUG docker.io/acme/app:latest\n", 1},
		{"kubectl namespace before rollout", "release:\n  stage: release\n  script:\n    - docker push registry.example.com/app:v1\n    - kubectl -n prod rollout restart deployment/app\n", 0},
		{"kubectl flag with = before apply", "release:\n  stage: release\n  script:\n    - docker push registry.example.com/app:v1\n    - kubectl --context=prod apply -f k8s/\n", 0},
		{"kubectl get is no deploy", "release:\n  stage: release\n  script:\n    - docker push registry.example.com/app:v1\n    - kubectl -n prod get pods\n", 1},
		{"signed in a later job", "release:\n  stage: release\n  script:\n    - docker push registry.example.com/app:v1\nsign:\n  stage: sign\n  needs: [release]\n  script:\n    - cosign sign --yes registry.example.com/app@$DIGEST\n", 0},
		{"signed in a later job via template", ".sign:\n  script:\n    - cosign sign --yes registry.example.com/app@$DIGEST\nrelease:\n  stage: release\n  script:\n    - docker push registry.example.com/app:v1\nsign:\n  extends: .sign\n  needs:\n    - job: release\n", 0},
		{"sign job for another push", "release:\n  stage: release\n  script:\n    - docker push registry.example.com/app:v1\nsign:\n  needs: [build]\n  script:\n    - cosign sign --yes registry.example.com/other@$DIGEST\n", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := findings045(t, tc.yaml); len(got) != tc.want {
				t.Errorf("got %d findings, want %d: %+v", len(got), tc.want, got)
			}
		})
	}
}

// Second 1.31.0 sample: a branch tag through $CI_COMMIT_BRANCH, a crane tag
// that repeats the image's tag, and a push in a job that runs only in merge
// request pipelines.
func TestGL045_ReleaseSample131Second(t *testing.T) {
	for _, tc := range []struct {
		name, yaml string
		want       int
	}{
		{"commit branch tag", "deploy:\n  stage: deploy\n  script:\n    - docker push ${CI_REGISTRY_IMAGE}/app:${CI_COMMIT_BRANCH}\n", 0},
		{"crane tag same tag", "release:\n  stage: release\n  script:\n    - crane tag registry.example.com/app:$CI_COMMIT_SHA $CI_COMMIT_SHA\n", 0},
		{"crane tag new tag", "release:\n  stage: release\n  script:\n    - crane tag registry.example.com/app:$CI_COMMIT_SHA v1.2.3\n", 1},
		{"MR-only job", "publish:\n  stage: publish\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n      when: manual\n  script:\n    - docker push registry.example.com/app:$CI_COMMIT_SHA\n", 0},
		{"branch then tag variable", "deploy:\n  stage: deploy\n  script:\n    - docker push $CI_REGISTRY_IMAGE/app:$CI_COMMIT_BRANCH$CI_COMMIT_TAG\n", 1},
		{"MR-only package publish", "publish:\n  stage: publish\n  rules:\n    - if: $CI_MERGE_REQUEST_TARGET_BRANCH_NAME == \"main\"\n  script:\n    - npm publish --access public\n", 1},
		{"MR or default branch", "publish:\n  stage: publish\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH\n  script:\n    - docker push registry.example.com/app:v1\n", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := findings045(t, tc.yaml); len(got) != tc.want {
				t.Errorf("got %d findings, want %d: %+v", len(got), tc.want, got)
			}
		})
	}
}
