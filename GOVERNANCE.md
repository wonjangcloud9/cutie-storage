# Governance

Cutie Storage is a developer preview maintained by one person. This file describes how the project is run today. It will be updated when that changes.

## Maintainer

The repository owner, [@wonjangcloud9](https://github.com/wonjangcloud9), is the only maintainer. The maintainer has write access to the repository, decides what is merged and makes releases. There is no second reviewer, steering group, company or foundation behind the project, and no commitment on response times.

## Decisions

- Changes are proposed in issues and pull requests. [CONTRIBUTING.md](CONTRIBUTING.md) lists the checks to run and what a pull request should describe.
- The maintainer makes the final decision on scope, design and compatibility.
- The checks in [sdk.yml](.github/workflows/sdk.yml) run on pushes to main and on pull requests targeting main.
- Security reports follow [SECURITY.md](SECURITY.md). Conduct reports follow [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Both are handled by the maintainer.

## Releases

- The version is the `version` field in `Cargo.toml`. User-visible changes are recorded in [CHANGELOG.md](CHANGELOG.md).
- The maintainer makes a release by pushing a `v<version>` tag that matches `Cargo.toml`. The [release workflow](.github/workflows/release.yml) then builds the binaries and the container image and creates the GitHub Release.
- While the version is 0.x, any release may contain incompatible changes. There are no long-term support branches.

## Becoming a maintainer

There is no formal process yet. The maintainer may invite a contributor who has a record of merged changes and of helping with review or triage. When a second maintainer joins, this file will name the maintainers and describe how they decide together.

## Changing this document

Changes to this file are proposed by pull request and decided by the maintainer.
