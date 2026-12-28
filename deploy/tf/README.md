# OpenTofu/Terraform modules

For distribution/publishing, Truster OpenTofu/Terraform modules can be found at:

- https://github.com/truster-dev/terraform-aws-truster for AWS
- https://github.com/truster-dev/terraform-google-truster for Google

However, the source code for these modules is canonically maintained in
`deploy/tf/aws` and `deploy/tf/google`. Identical configuration schema,
rendering, release downloads, and userdata HCL is owned in `deploy/tf/common`
and linked into both provider trees. Distribution/publishing repositories
contain generated, symlink-free copies and must not be edited directly.

Generate both modules under an output directory:

```sh
scripts/generate-tf-modules.sh /tmp/truster-tf
```

The output directory may be new or a previous output from this script. To avoid
destructive mistakes, the generator refuses to replace any other existing
directory.

To compare output with directories arranged as `<root>/aws` and
`<root>/google`, use `--check <expected-root> <output-root>`. Validation should
run `fmt -check`, `init -backend=false`, `validate`, and `test` in each generated
directory, rather than in the canonical symlinked trees.

After the application release completes, the `tf-modules` job in
`.github/workflows/release.yaml` calls `.github/workflows/release-tf.yml` to
validate both generated modules and synchronize changed modules to
`truster-dev/terraform-aws-truster` and
`truster-dev/terraform-google-truster`. Configure a GitHub App with Contents
read/write access to those two repositories, set its app ID in the repository
variable `TF_SYNC_APP_ID`, and store its private key in the repository secret
`TF_SYNC_APP_KEY`.

For each provider independently, the workflow compares generated output with
the distribution repository's `main` branch. An unchanged module is skipped. A
changed module receives the same tag as the Truster release. The workflow
checks both repositories for conflicting tags before changing either one.
GitHub signs the sync App's commit on `main`. The workflow verifies the author,
signature and generated tree before creating the annotated tag. If tagging
fails, rerun the same release while its commit is still at the tip of `main`;
the workflow completes the missing tag without creating another commit.
