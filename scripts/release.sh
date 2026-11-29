#!/usr/bin/env bash
set -euo pipefail

usage() {
    printf 'Usage: %s <patch|minor|major|X.Y.Z> [--execute]\n' "${0##*/}"
}

die() {
    printf 'release: %s\n' "$*" >&2
    exit 1
}

if [[ ${1:-} == "-h" || ${1:-} == "--help" ]]; then
    usage
    exit 0
fi

if (( $# < 1 || $# > 2 )); then
    usage >&2
    exit 2
fi

release_target=$1
execute=false
if (( $# == 2 )); then
    [[ $2 == "--execute" ]] || { usage >&2; exit 2; }
    execute=true
fi

case "$release_target" in
    patch|minor|major) ;;
    *)
        [[ $release_target =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || {
            usage >&2
            exit 2
        }
        ;;
esac

command -v git >/dev/null 2>&1 || die "git is required"
command -v cargo >/dev/null 2>&1 || die "cargo is required"
cargo release --version >/dev/null 2>&1 || die "cargo-release is required; install it with: cargo install cargo-release --locked"

[[ $(git branch --show-current) == "main" ]] || die "releases must be made from the main branch"
[[ -z $(git status --porcelain) ]] || die "the working tree must be clean"
git remote get-url origin >/dev/null 2>&1 || die "git remote 'origin' is required"
git fetch --quiet origin +refs/heads/main:refs/remotes/origin/main || die "could not fetch origin/main"
[[ $(git rev-parse HEAD) == "$(git rev-parse refs/remotes/origin/main)" ]] || \
    die "main must be up to date with origin/main before releasing"

current_version=$(awk '
    /^\[package\]$/ { in_package = 1; next }
    /^\[/ { in_package = 0 }
    in_package && /^version = "[^\"]+"$/ {
        sub(/^version = "/, "")
        sub(/"$/, "")
        print
        exit
    }
' Cargo.toml)
[[ $current_version =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || \
    die "Cargo.toml must have a stable X.Y.Z package version"

if [[ $release_target =~ ^[0-9] ]]; then
    release_version=$release_target
else
    IFS=. read -r major minor patch <<< "$current_version"
    case "$release_target" in
        major) release_version="$((10#$major + 1)).0.0" ;;
        minor) release_version="$major.$((10#$minor + 1)).0" ;;
        patch) release_version="$major.$minor.$((10#$patch + 1))" ;;
    esac
fi
release_tag="v$release_version"

printf 'Running release checks for %s (tag %s)\n' "$release_target" "$release_tag"
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked

release_args=("$release_target" --no-confirm)
if [[ $execute == true ]]; then
    release_args+=(--execute)
fi
cargo release "${release_args[@]}"

if [[ $execute == false ]]; then
    printf '\nDry run complete. Review the output, then run: %s %s --execute\n' "${0##*/}" "$release_target"
    exit 0
fi

if command -v gh >/dev/null 2>&1; then
    if gh release create "$release_tag" --generate-notes --verify-tag; then
        printf 'Created GitHub release %s; the package workflow will attach the Ubuntu packages.\n' "$release_tag"
    else
        printf 'The git release completed, but GitHub release creation failed. Retry with:\n  gh release create %s --generate-notes --verify-tag\n' "$release_tag" >&2
        exit 1
    fi
else
    printf 'Git release completed. Create the GitHub release to trigger package builds:\n  gh release create %s --generate-notes --verify-tag\n' "$release_tag"
fi