"""Deployment contract checks; extracted bash uses local YC/Docker stubs and real jq."""

import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = (ROOT / ".github/workflows/deploy-yc.yml").read_text()
INDEX_DIGEST = "sha256:" + "1" * 64
PLATFORM_DIGEST = "sha256:" + "2" * 64


def step(name):
    match = re.search(
        r"^      - name: " + re.escape(name) + r"\n(.*?)(?=^      - |\Z)",
        WORKFLOW,
        re.MULTILINE | re.DOTALL,
    )
    if not match:
        raise AssertionError(f"missing step: {name}")
    return match.group(1)


def script(name):
    body = step(name).split("        run: |\n", 1)[1]
    return "\n".join(line[10:] for line in body.splitlines())


class IdentityDeployTests(unittest.TestCase):
    def test_manual_only_and_no_mutations_or_automatic_restore(self):
        triggers = WORKFLOW.split("\non:\n", 1)[1].split("\npermissions:", 1)[0]
        self.assertEqual(re.findall(r"^  (\w+):", triggers, re.MULTILINE), ["workflow_dispatch"])
        self.assertIn("default: normal", triggers)
        self.assertNotIn("workflow_run", WORKFLOW)
        self.assertNotIn("serverless container rollback", WORKFLOW)
        self.assertNotIn("docker build ", WORKFLOW)
        self.assertNotIn("looks-telemetry-smoke.py", WORKFLOW)
        self.assertNotIn("/v1/public/installations", WORKFLOW)
        self.assertIn("No automatic rollback or schema mutation", WORKFLOW)
        self.assertIn("ref: main", WORKFLOW.split("\n  deploy:\n", 1)[0])

    def test_exact_ref_is_validated_before_checkout_and_yc(self):
        sha = "a" * 40
        for ref, tag, mode, valid in [
            (sha, "sha-" + sha, "normal", True),
            (sha, "sha-" + sha, "maintenance", True),
            ("main", "sha-" + sha, "normal", False),
            ("A" * 40, "sha-" + "A" * 40, "normal", False),
            (sha, "sha-" + "b" * 40, "normal", False),
            (sha + "\n", "sha-" + sha + "\n", "normal", False),
            ("$(exit 0)", "sha-$(exit 0)", "normal", False),
            (sha, "sha-" + sha, "other", False),
        ]:
            with self.subTest(ref=ref, mode=mode):
                result = subprocess.run(
                    ["bash", "-eo", "pipefail", "-c", script("Validate immutable inputs")],
                    env={**os.environ, "DEPLOY_REF": ref, "IMAGE_TAG": tag, "IMAGE_DIGEST": INDEX_DIGEST,
                         "DEPLOY_MODE": mode, "IDENTITY_PUBLIC_URL": "https://example.invalid"},
                    capture_output=True,
                )
                self.assertEqual(result.returncode == 0, valid)
        deploy = WORKFLOW.split("  deploy:\n", 1)[1]
        self.assertLess(deploy.index("Validate immutable inputs"), deploy.index("actions/checkout"))
        self.assertLess(deploy.index("Require successful CI"), deploy.index("Install YC CLI"))
        self.assertIn("ref: ${{ env.DEPLOY_REF }}", deploy)
        for body in re.findall(r"^        run: \|\n((?:          .*\n|\n)*)", WORKFLOW, re.MULTILINE):
            self.assertNotIn("${{", body)
            syntax = subprocess.run(["bash", "-n"], input=body, capture_output=True, text=True)
            self.assertEqual(syntax.returncode, 0, syntax.stderr)

    def test_image_digest_input_is_required_and_canonical(self):
        for mode in ("normal", "maintenance"):
            for digest in (
                INDEX_DIGEST, None, "", "sha256:" + "1" * 63, "sha256:" + "1" * 65,
                "SHA256:" + "a" * 64, "sha256:" + "A" * 64,
                " " + INDEX_DIGEST, INDEX_DIGEST + " ", INDEX_DIGEST + "\n",
                "\n" + INDEX_DIGEST, INDEX_DIGEST + "\nother",
                "sha512:" + "1" * 64, "sha-" + "a" * 40,
                "ghcr.io/linkasu/linka.identity@" + INDEX_DIGEST,
                "$(exit 0)", INDEX_DIGEST + ",PUBLIC_ACCOUNT_ENABLED=true",
            ):
                with self.subTest(mode=mode, digest=digest):
                    env = {**os.environ, "DEPLOY_REF": "a" * 40, "IMAGE_TAG": "sha-" + "a" * 40,
                           "DEPLOY_MODE": mode, "IDENTITY_PUBLIC_URL": "https://example.invalid"}
                    env.pop("IMAGE_DIGEST", None)
                    if digest is not None:
                        env["IMAGE_DIGEST"] = digest
                    result = subprocess.run(
                        ["bash", "-eo", "pipefail", "-c", script("Validate immutable inputs")],
                        env=env, capture_output=True, text=True,
                    )
                    self.assertEqual(result.returncode == 0, digest == INDEX_DIGEST, result.stderr)
        inputs = WORKFLOW.split("    inputs:\n", 1)[1].split("\npermissions:", 1)[0]
        self.assertRegex(inputs, r"(?m)^      image_digest:\n")
        digest_input = re.search(r"(?m)^      image_digest:\n((?:        .*\n)*)", inputs).group(1)
        self.assertIn("        type: string\n", digest_input)
        self.assertIn("        required: true\n", digest_input)
        self.assertNotIn("default:", digest_input)
        deploy = WORKFLOW.split("  deploy:\n", 1)[1]
        self.assertIn("      IMAGE_DIGEST: ${{ inputs.image_digest }}\n", deploy)
        for operational in ("actions/checkout", "Install YC CLI", "Configure service account",
                            "Mirror immutable image"):
            self.assertLess(deploy.index("Validate immutable inputs"), deploy.index(operational))

    def mirror(self, index, target_digest=PLATFORM_DIGEST, fail=""):
        # Docker records argv only, ignores fake credential stdin, and rejects unknown commands.
        with tempfile.TemporaryDirectory(prefix=".deploy-test-", dir=ROOT) as directory:
            home = Path(directory)
            docker = home / "docker"
            docker.write_text("""#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
args = sys.argv[1:]
with open(os.environ["TEST_DOCKER_CALLS"], "a") as output:
    output.write(json.dumps(args) + "\\n")
source = "ghcr.io/linkasu/linka.identity@" + os.environ["TEST_PLATFORM_DIGEST"]
target = "cr.yandex/test-registry/linka-identity:" + os.environ["IMAGE_TAG"]
commands = {
    "ghcr-login": ["login", "ghcr.io", "--username", "fake-actor", "--password-stdin"],
    "yc-login": ["login", "cr.yandex", "--username", "json_key", "--password-stdin"],
    "source-inspect": ["buildx", "imagetools", "inspect",
                       "ghcr.io/linkasu/linka.identity@" + os.environ["IMAGE_DIGEST"], "--raw"],
    "pull": ["pull", "--platform", "linux/amd64", source],
    "tag": ["tag", source, target],
    "push": ["push", "--platform", "linux/amd64", target],
    "target-inspect": ["buildx", "imagetools", "inspect", target,
                       "--format", "{{json .Manifest.Digest}}"],
}
name = next((name for name, expected in commands.items() if args == expected), None)
if name is None:
    sys.exit("unexpected Docker argv: " + repr(args))
if name == os.environ["TEST_DOCKER_FAIL"]:
    sys.exit(23)
if name == "source-inspect":
    sys.stdout.write(Path(os.environ["TEST_INDEX"]).read_text())
elif name == "target-inspect":
    sys.stdout.write(Path(os.environ["TEST_TARGET"]).read_text())
""")
            docker.chmod(0o700)
            index_file, target_file = home / "index.json", home / "target.json"
            index_file.write_text(index if isinstance(index, str) else json.dumps(index))
            target_file.write_text(json.dumps(target_digest))
            calls_file, output_file = home / "calls.jsonl", home / "output"
            env = {**os.environ, "PATH": str(home) + os.pathsep + os.environ["PATH"],
                   "IMAGE_TAG": "sha-" + "a" * 40, "IMAGE_DIGEST": INDEX_DIGEST,
                   "GHCR_TOKEN": "fake-token", "GHCR_ACTOR": "fake-actor",
                   "YC_SA_KEY_JSON": "fake-key", "YC_REGISTRY_ID": "test-registry",
                   "GITHUB_OUTPUT": str(output_file), "TEST_DOCKER_CALLS": str(calls_file),
                   "TEST_INDEX": str(index_file), "TEST_TARGET": str(target_file),
                   "TEST_PLATFORM_DIGEST": PLATFORM_DIGEST, "TEST_DOCKER_FAIL": fail}
            result = subprocess.run(
                ["bash", "-eo", "pipefail", "-c", script("Mirror immutable image and resolve exact digest")],
                env=env, capture_output=True, text=True,
            )
            calls = [json.loads(line) for line in calls_file.read_text().splitlines()] if calls_file.exists() else []
            return result, calls, output_file.read_text() if output_file.exists() else ""

    def test_mirror_preserves_approved_platform_digest(self):
        for root_media, image_media in (
            ("application/vnd.oci.image.index.v1+json", "application/vnd.oci.image.manifest.v1+json"),
            ("application/vnd.docker.distribution.manifest.list.v2+json",
             "application/vnd.docker.distribution.manifest.v2+json"),
        ):
            with self.subTest(media=root_media):
                index = {"schemaVersion": 2, "mediaType": root_media, "manifests": [
                    {"mediaType": image_media, "digest": PLATFORM_DIGEST,
                     "platform": {"os": "linux", "architecture": "amd64"}},
                    {"mediaType": image_media, "digest": "sha256:" + "3" * 64,
                     "platform": {"os": "unknown", "architecture": "unknown"},
                     "annotations": {"vnd.docker.reference.type": "attestation-manifest"}},
                    {"mediaType": image_media, "digest": "sha256:" + "4" * 64,
                     "platform": {"os": "linux", "architecture": "arm64"}},
                ]}
                result, calls, output = self.mirror(index)
                self.assertEqual(result.returncode, 0, result.stderr)
                source = "ghcr.io/linkasu/linka.identity@" + PLATFORM_DIGEST
                target = "cr.yandex/test-registry/linka-identity:sha-" + "a" * 40
                self.assertEqual(calls, [
                    ["login", "ghcr.io", "--username", "fake-actor", "--password-stdin"],
                    ["login", "cr.yandex", "--username", "json_key", "--password-stdin"],
                    ["buildx", "imagetools", "inspect", "ghcr.io/linkasu/linka.identity@" + INDEX_DIGEST, "--raw"],
                    ["pull", "--platform", "linux/amd64", source],
                    ["tag", source, target],
                    ["push", "--platform", "linux/amd64", target],
                    ["buildx", "imagetools", "inspect", target, "--format", "{{json .Manifest.Digest}}"],
                ])
                self.assertEqual(output, "image_ref=cr.yandex/test-registry/linka-identity@" + PLATFORM_DIGEST + "\n")
                self.assertNotEqual(INDEX_DIGEST, PLATFORM_DIGEST)

    def test_mirror_rejects_unbound_artifacts(self):
        descriptor = {"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": PLATFORM_DIGEST,
                      "platform": {"os": "linux", "architecture": "amd64"}}
        index = {"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
                 "manifests": [descriptor]}
        invalid_indexes = [
            ("invalid-json", "{"), ("null", None), ("array", []), ("missing-root", {}),
            ("version", {**index, "schemaVersion": 1}),
            ("string-version", {**index, "schemaVersion": "2"}),
            ("missing-version", {key: value for key, value in index.items() if key != "schemaVersion"}),
            ("root-media", {**index, "mediaType": "application/octet-stream"}),
            ("missing-root-media", {key: value for key, value in index.items() if key != "mediaType"}),
            ("single-manifest", {"schemaVersion": 2, "mediaType": descriptor["mediaType"]}),
            ("missing-manifests", {key: value for key, value in index.items() if key != "manifests"}),
            ("null-manifests", {**index, "manifests": None}),
            ("object-manifests", {**index, "manifests": {"image": descriptor}}),
            ("zero", {**index, "manifests": []}),
            ("duplicate", {**index, "manifests": [descriptor, descriptor]}),
            ("duplicate-unsupported-media", {**index, "manifests": [
                descriptor, {**descriptor, "mediaType": "application/octet-stream"}]}),
            ("null-descriptor", {**index, "manifests": [None]}),
            ("wrong-arch", {**index, "manifests": [{**descriptor, "platform": {"os": "linux", "architecture": "arm64"}}]}),
            ("wrong-os", {**index, "manifests": [{**descriptor, "platform": {"os": "windows", "architecture": "amd64"}}]}),
            ("missing-platform", {**index, "manifests": [{key: value for key, value in descriptor.items() if key != "platform"}]}),
            ("unsupported-media", {**index, "manifests": [{**descriptor, "mediaType": index["mediaType"]}]}),
            ("missing-media", {**index, "manifests": [{key: value for key, value in descriptor.items() if key != "mediaType"}]}),
            ("missing-digest", {**index, "manifests": [{key: value for key, value in descriptor.items() if key != "digest"}]}),
            ("multiple-documents", json.dumps(index) + "\n" + json.dumps(index)),
        ]
        for digest in (None, 42, "", "sha256:" + "A" * 64, "sha256:short", PLATFORM_DIGEST + "\n",
                       "sha512:" + "2" * 64, " " + PLATFORM_DIGEST):
            invalid_indexes.append(("selected-digest-" + repr(digest),
                                    {**index, "manifests": [{**descriptor, "digest": digest}]}))
        for name, invalid in invalid_indexes:
            with self.subTest(index=name):
                result, calls, output = self.mirror(invalid)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(output, "")
                self.assertIn(["buildx", "imagetools", "inspect",
                               "ghcr.io/linkasu/linka.identity@" + INDEX_DIGEST, "--raw"], calls)
                self.assertFalse(any(call[0] in ("pull", "tag", "push") for call in calls), calls)
        for digest in (None, 42, "", "sha256:short", "sha256:" + "A" * 64,
                       PLATFORM_DIGEST + "\n", INDEX_DIGEST, "sha256:" + "5" * 64):
            with self.subTest(target_digest=digest):
                result, calls, output = self.mirror(index, target_digest=digest)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(output, "")
        for failure, forbidden in (
            ("ghcr-login", ("pull", "tag", "push")),
            ("yc-login", ("pull", "tag", "push")),
            ("source-inspect", ("pull", "tag", "push")),
            ("pull", ("tag", "push")), ("tag", ("push",)),
            ("push", ("buildx",)), ("target-inspect", ()),
        ):
            with self.subTest(cli_failure=failure):
                result, calls, output = self.mirror(index, fail=failure)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(output, "")
                after_failure = calls[3:] if failure == "push" else calls
                self.assertFalse(any(call[0] in forbidden for call in after_failure), calls)

    def test_ci_exact_success_and_schema_read_only_gate(self):
        ci = step("Require successful CI for exact commit")
        self.assertIn("GH_TOKEN: ${{ github.token }}", ci)
        self.assertIn('--workflow ci.yml --commit "$DEPLOY_REF"', ci)
        self.assertIn('.headSha == $ref and .conclusion == "success"', ci)
        self.assertIn("actions: read", WORKFLOW)
        self.assertIn("const Version = uint64(3)", WORKFLOW)
        schema = step("Check schema from exact image digest without migration")
        self.assertIn("if: inputs.mode == 'normal'", schema)
        self.assertIn('"$IMAGE_REF" -check', schema)
        self.assertIn("target=/run/secrets/ydb-sa.json,readonly", schema)
        self.assertEqual(WORKFLOW.count("--entrypoint /usr/local/bin/schema"), 1)
        self.assertLess(WORKFLOW.index("Check schema from exact"), WORKFLOW.index("name: Deploy immutable revision"))

    def test_mode_specific_operations(self):
        for name in ["Apply and verify gateway rate limit",
                     "Drain required workers through direct IAM invocation",
                     "Production readiness and JWKS smoke"]:
            self.assertIn("if: inputs.mode == 'normal'", step(name))
        maintenance = step("Verify maintenance health and unavailable readiness")
        self.assertIn("if: inputs.mode == 'maintenance'", maintenance)
        self.assertIn('.mode == "maintenance"', maintenance)
        self.assertIn('"$health_status" == 200', maintenance)
        self.assertIn("== 503", maintenance)
        self.assertNotIn("workers/tick", maintenance)
        self.assertIn("SECONDS < deadline", maintenance)
        self.assertIn("SECONDS < deadline", step("Drain required workers through direct IAM invocation"))
        self.assertIn('"$IDENTITY_PUBLIC_URL/internal/workers/tick")" = 404', WORKFLOW)

    def deploy_args(self, mode, **overrides):
        # All files and fake credentials stay inside this project; no real YC calls.
        with tempfile.TemporaryDirectory(prefix=".deploy-test-", dir=ROOT) as directory:
            home = Path(directory)
            yc = home / "yandex-cloud/bin/yc"
            yc.parent.mkdir(parents=True)
            yc.write_text('#!/usr/bin/env python3\nimport json, os, sys\n'
                          'open(os.environ["TEST_YC_ARGS"], "w").write(json.dumps(sys.argv[1:]))\n')
            yc.chmod(0o700)
            output = home / "args.json"
            env = {**os.environ, "HOME": str(home), "TEST_YC_ARGS": str(output),
                   "DEPLOY_MODE": mode, "IMAGE_REF": "image@sha256:exact", "YC_RUNTIME_SA_ID": "runtime"}
            for key in re.findall(r"^          (\w+):", step("Deploy immutable revision"), re.MULTILINE):
                env.setdefault(key, "")
            if mode == "normal":
                env.update({key: "configured" for key in (
                    "YDB_ENDPOINT", "YDB_DATABASE", "EMAIL_KEY_ACTIVE_ID", "PUBLIC_INSTALLATION_PRODUCTS",
                    "PUBLIC_INSTALLATION_POLICY_VERSION", "YC_LOCKBOX_SECRET_ID", "YC_LOCKBOX_SECRET_VERSION_ID")})
                env.update(PUBLIC_ACCOUNT_ENABLED="false", PUBLIC_ACCOUNT_POLICY_VERSION="product-registration-v1",
                           PUBLIC_ACCOUNT_OTP_KEY_ID="otp-v1", PUBLIC_REGISTRATION_CAPABILITY_ENABLED="false")
            env.update(overrides)
            result = subprocess.run(["bash", "-eo", "pipefail", "-c", script("Deploy immutable revision")],
                                    env=env, capture_output=True, text=True)
            return result, json.loads(output.read_text()) if output.exists() else None

    def test_maintenance_has_only_minimal_runtime_env_and_no_secret_refs(self):
        for enabled in ("false", "true"):
            with self.subTest(capability=enabled):
                result, args = self.deploy_args("maintenance", PUBLIC_REGISTRATION_CAPABILITY_ENABLED=enabled)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertNotIn("--secret", args)
                environments = [args[i + 1] for i, arg in enumerate(args) if arg == "--environment"]
                self.assertEqual(environments, ["HTTP_ADDR=:8080,DEPLOYMENT_ENVIRONMENT=production",
                                                "IDENTITY_MAINTENANCE_MODE=true"])
                self.assertIn("runtime", args)

    def test_registration_capability_input_defaults_off(self):
        triggers = WORKFLOW.split("\non:\n", 1)[1].split("\npermissions:", 1)[0]
        self.assertRegex(
            triggers,
            r"(?m)^      registration_capability:\n"
            r"(?:        [^\n]*\n)*        type: boolean\n"
            r"(?:        [^\n]*\n)*        default: false\n"
            r"(?:        [^\n]*\n)*        required: false\n",
        )
        self.assertIn(
            "          PUBLIC_REGISTRATION_CAPABILITY_ENABLED: "
            "${{ inputs.registration_capability && 'true' || 'false' }}\n",
            step("Deploy immutable revision"),
        )
        result, args = self.deploy_args("normal")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("PUBLIC_REGISTRATION_CAPABILITY_ENABLED=false", args)

    def test_registration_capability_normal_boolean_is_independent_of_accounts(self):
        for enabled in ("false", "true"):
            with self.subTest(capability=enabled):
                result, args = self.deploy_args("normal", PUBLIC_REGISTRATION_CAPABILITY_ENABLED=enabled)
                self.assertEqual(result.returncode, 0, result.stderr)
                environments = [args[i + 1] for i, arg in enumerate(args) if arg == "--environment"]
                pairs = [pair for environment in environments for pair in environment.split(",")]
                self.assertEqual(
                    [pair for pair in pairs if pair.startswith("PUBLIC_REGISTRATION_CAPABILITY_ENABLED=")],
                    ["PUBLIC_REGISTRATION_CAPABILITY_ENABLED=" + enabled],
                )
                self.assertEqual([pair for pair in pairs if pair.startswith("PUBLIC_ACCOUNT_ENABLED=")],
                                 ["PUBLIC_ACCOUNT_ENABLED=false"])
                secrets = [args[i + 1] for i, arg in enumerate(args) if arg == "--secret"]
                self.assertEqual(secrets, [
                    f"environment-variable={env},id=configured,version-id=configured,key={key}"
                    for env, key in (
                        ("WORKLOADS_JSON", "workloads_json"), ("PRODUCTS_JSON", "products_json"),
                        ("PAIRWISE_ID_KEY_BASE64", "pairwise_id_key_base64"),
                        ("EMAIL_YC_KMS_KEYS_JSON", "email_yc_kms_keys_json"),
                        ("BLIND_INDEX_KEYS_JSON", "blind_index_keys_json"),
                        ("TOKEN_SIGNING_KEYS_JSON", "token_signing_keys_json"),
                    )
                ])

    def test_registration_capability_rejects_noncanonical_values_before_yc(self):
        for value in ("", "yes", " true ", "true,PUBLIC_ACCOUNT_ENABLED=true", "$(exit 99)", "true\n"):
            with self.subTest(capability=value):
                result, args = self.deploy_args("normal", PUBLIC_REGISTRATION_CAPABILITY_ENABLED=value)
                self.assertNotEqual(result.returncode, 0)
                self.assertIsNone(args)

    def test_normal_preserves_core_refs_and_fixed_budget(self):
        policies = 'one=v1;two=v2;$(exit 99)'
        result, args = self.deploy_args("normal", PUBLIC_ADDITIONAL_POLICIES=policies)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("PUBLIC_INSTALLATION_ADDITIONAL_POLICIES=" + policies, args)
        self.assertIn("PUBLIC_ACCOUNT_PRODUCTS=", args)
        combined = " ".join(args)
        self.assertIn("IDENTITY_MAINTENANCE_MODE=false", combined)
        self.assertIn("PUBLIC_ACCOUNT_DAILY_LIMIT=200", combined)
        self.assertNotIn("vars.PUBLIC_ACCOUNT_DAILY_LIMIT", WORKFLOW)
        self.assertEqual(args.count("--secret"), 6)
        for key in ("workloads_json", "products_json", "pairwise_id_key_base64", "email_yc_kms_keys_json",
                    "blind_index_keys_json", "token_signing_keys_json"):
            self.assertIn("key=" + key, combined)
        self.assertNotIn("key=public_account_", combined)

    def test_i1_secret_refs_are_conditional_and_required(self):
        required = dict(I1_LOCKBOX_SECRET_ID="i1", I1_LOCKBOX_VERSION_ID="version",
                        PUBLIC_ACCOUNT_SMTP_ADDR="smtp.example:587", PUBLIC_ACCOUNT_SMTP_FROM="sender@example.invalid")
        for missing in required:
            with self.subTest(missing=missing):
                result, args = self.deploy_args("normal", PUBLIC_ACCOUNT_ENABLED="true", **{**required, missing: ""})
                self.assertNotEqual(result.returncode, 0)
                self.assertIsNone(args)
        result, args = self.deploy_args("normal", PUBLIC_ACCOUNT_ENABLED="true", **required)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(args.count("--secret"), 9)
        for env, key in [("PUBLIC_ACCOUNT_OTP_KEY_BASE64", "public_account_otp_key_base64"),
                         ("PUBLIC_ACCOUNT_SMTP_USER", "public_account_smtp_user"),
                         ("PUBLIC_ACCOUNT_SMTP_PASSWORD", "public_account_smtp_password")]:
            self.assertIn(f"environment-variable={env},id=i1,version-id=version,key={key}", args)
        for name in ("PUBLIC_ACCOUNT_ENABLED", "PUBLIC_ACCOUNT_POLICY_VERSION", "PUBLIC_ACCOUNT_OTP_KEY_ID"):
            self.assertRegex(step("Deploy immutable revision"), name + r": \$\{\{ vars\." + name + r" \|\| '")


if __name__ == "__main__":
    unittest.main()
