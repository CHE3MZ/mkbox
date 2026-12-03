# Maintainer's guide

This is a short guide for maintainers of the project, be it humans or agents
working on the project. This guide must be followed in order to keep the code
high quality!

## Requirements

You will need these tools in order to be able to run all of the DevOps
workflows for this project!

#### Essentials:

* taskfile (go-task)
* A GitHub account (if you have forked the project you need to enable actions manually in the Actions page of your fork)
* The base Rust toolchain (rust + cargo) (rustup is recommended for managing these)
* Git
* The GitHub CLI (gh)
* MkDocs (material for mkdocs)
* sh or bash (if you are on Windows, use busybox, you can install it via scoop with `scoop install busybox`)

#### Optional but highly recommended:

* cargo-deny
* cargo-audit
* cargo-llvm-cov
* cargo-machete
* cargo-msrv
* cargo-mutants
* cargo-nextest
* cargo-outdated
* cargo-semver-checks
* osv-scanner
* git-cliff
* shellcheck
* actionlint
* trufflehog
* gitleaks
* betterleaks
* zizmor
* pinact
* shfmt
* taplo
* lychee
* uv
* fd

#### Optional

* grcov (mozilla)
* coveralls CLI
* scorecard
* opengrep
* jq
* gron

#### Platform test tools

The platform test tasks run in a VM and need a VM tool:

* `msb` for `task platform-test-linux` (works on macos windows and linux)
* `wsb` for `task platform-test-windows` (only works on windows)
* `tart` for `task platform-test-macos` (only works on macos)

The tasks also use `openssl` on macOS, `jq` on Windows, and `shuf` on Linux and Windows (busybox provides it on Windows).

## Making changes

After you have made your changes, run the following locally if possible:

```sh
task ops
```

This runs the taskfile's `ops` task, which helps you catch errors locally.

If you have the other optional tools mentioned in the requirements section, run the other quality check tasks to make sure your changes are valid.

After making all of the changes, commit them to the current active branch you are on (you must NOT commit to the master branch if you have forked the project, in any other case feel free to use the master branch).
Before committing, make sure that:

* you ran the local CI checks as mentioned previously
* you wrote a commit message that is short and uses the `conventional-commits` format
* you did not stage build artifacts etc.
* you staged the relevant changes for your commit, do not stage and commit any and all changes that you have made at once, make sure to always commit your changes in parts and chunks instead of committing them as one huge commit

After you commit your changes, push them to your remote.
Then, using the GitHub CLI (gh), or via the GitHub web interface, watch the status of the GitHub Actions that will automatically trigger after your push.
(If you are working from the terminal, the GitHub CLI (gh) can already do all of that plus more just from the terminal. Run `gh help` to see how you can view your actions. A few common commands are `gh run watch` to watch action status live, `gh run list` to see recent action runs, `gh run view` to view details for a run, and `gh workflow run` to run a workflow manually.)

## Docs

`docs/index.md` is generated from `README.md` by the MkDocs hook. Edit the README, then build the site with:

```sh
task docs
```

## Contributing

If you want to contribute to the project, you can fork the original repo and check out [this guide for making a PR](https://raw.githubusercontent.com/CHE3MZ/mkbox/master/.github/contributing.md) :D
