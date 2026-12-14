#!/usr/bin/env bash
set -euo pipefail

usage() {
    printf 'Usage: %s <patch|minor|major|X.Y.Z> [--execute]\n' "${0##*/}"
    printf '       %s --finish X.Y.Z\n' "${0##*/}"
}

die() {
    printf 'release: %s\n' "$*" >&2
    exit 1
}

valid_version() {
    [[ $1 =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]
}

read_package_version() {
    awk '
        /^\[package\]$/ { in_package = 1; next }
        /^\[/ { in_package = 0 }
        in_package && /^version = "[^"]+"$/ {
            sub(/^version = "/, "")
            sub(/"$/, "")
            print
            exit
        }
    ' Cargo.toml
}

require_environment() {
    command -v git >/dev/null 2>&1 || die "git is required"
    command -v cargo >/dev/null 2>&1 || die "cargo is required"
    command -v gh >/dev/null 2>&1 || die "GitHub CLI is required; install it from https://cli.github.com/"
    cargo release --version >/dev/null 2>&1 || die "cargo-release is required; install it with: cargo install cargo-release --locked"
    gh auth status >/dev/null 2>&1 || die "GitHub CLI must be authenticated; run: gh auth login"
    git remote get-url origin >/dev/null 2>&1 || die "git remote 'origin' is required"
    [[ -z $(git status --porcelain) ]] || die "the working tree must be clean"
}

fetch_main() {
    git fetch --quiet origin +refs/heads/main:refs/remotes/origin/main || die "could not fetch origin/main"
}

check_tag_available() {
    local tag=$1 remote_tag
    if git show-ref --verify --quiet "refs/tags/$tag"; then
        die "tag $tag already exists locally"
    fi
    remote_tag=$(git ls-remote --tags origin "refs/tags/$tag" "refs/tags/$tag^{}") || \
        die "could not check whether tag $tag exists on origin"
    [[ -z $remote_tag ]] || die "tag $tag already exists on origin"
}

check_branch_available() {
    local branch=$1 remote_branch
    git show-ref --verify --quiet "refs/heads/$branch" && die "branch $branch already exists locally"
    remote_branch=$(git ls-remote --heads origin "refs/heads/$branch") || \
        die "could not check whether branch $branch exists on origin"
    [[ -z $remote_branch ]] || die "branch $branch already exists on origin"
}

finish_release() {
    local version=$1 tag="v$1" branch="release/v$1" merge_commit local_tag_commit remote_tag_output remote_tag_commit

    merge_commit=$(gh pr list --state merged --base main --head "$branch" \
        --json mergeCommit --jq '.[0].mergeCommit.oid // empty') || die "could not find the merged release PR"
    [[ -n $merge_commit ]] || die "no merged PR from $branch into main was found"

    fetch_main
    git switch main >/dev/null || die "could not switch to main"
    git pull --ff-only origin main || die "could not fast-forward main from origin"
    [[ $(git rev-parse HEAD) == "$merge_commit" ]] || \
        die "main has advanced beyond the release PR merge commit; tag $merge_commit manually or rerun --finish before adding more commits"

    local current_version
    current_version=$(read_package_version)
    [[ $current_version == "$version" ]] || \
        die "main contains version $current_version, but --finish requested $version"

    local_tag_commit=""
    if git show-ref --verify --quiet "refs/tags/$tag"; then
        local_tag_commit=$(git rev-parse --verify "refs/tags/$tag^{commit}") || die "could not resolve local tag $tag"
        [[ $local_tag_commit == "$merge_commit" ]] || die "local tag $tag does not point to the release PR merge commit"
    fi

    remote_tag_output=$(git ls-remote --tags origin "refs/tags/$tag" "refs/tags/$tag^{}") || \
        die "could not check whether tag $tag exists on origin"
    remote_tag_commit=$(printf '%s\n' "$remote_tag_output" | awk -v ref="refs/tags/$tag" \
        '$2 == ref "^{}" { peeled = $1 } $2 == ref { direct = $1 } END { print (peeled != "" ? peeled : direct) }')
    if [[ -n $remote_tag_commit && $remote_tag_commit != "$merge_commit" ]]; then
        die "origin tag $tag does not point to the release PR merge commit"
    fi

    if [[ -z $local_tag_commit ]]; then
        if [[ -n $remote_tag_commit ]]; then
            git fetch --quiet origin "refs/tags/$tag:refs/tags/$tag" || die "could not fetch existing origin tag $tag"
            local_tag_commit=$(git rev-parse --verify "refs/tags/$tag^{commit}") || die "could not resolve fetched tag $tag"
            [[ $local_tag_commit == "$merge_commit" ]] || die "fetched tag $tag does not point to the release PR merge commit"
        else
            cargo release tag --execute --no-confirm
            local_tag_commit=$(git rev-parse --verify "refs/tags/$tag^{commit}") || die "cargo-release did not create tag $tag"
            [[ $local_tag_commit == "$merge_commit" ]] || die "cargo-release tagged a commit other than the release PR merge commit"
        fi
    fi

    if [[ -n $remote_tag_commit ]]; then
        printf 'Origin already has tag %s at the verified release commit.\n' "$tag"
    else
        git push origin "$tag" || die "could not push tag $tag to origin"
    fi
    if gh release view "$tag" >/dev/null 2>&1; then
        printf 'GitHub release %s already exists; leaving it unchanged.\n' "$tag"
    else
        gh release create "$tag" --generate-notes --verify-tag || \
            die "tag $tag is pushed, but GitHub release creation failed; retry with: gh release create $tag --generate-notes --verify-tag"
        printf 'Created GitHub release %s; the package workflow will attach the Ubuntu packages.\n' "$tag"
    fi
}

if [[ ${1:-} == "-h" || ${1:-} == "--help" ]]; then
    usage
    exit 0
fi

finish_mode=false
execute=false
if [[ ${1:-} == "--finish" ]]; then
    (( $# == 2 )) || { usage >&2; exit 2; }
    valid_version "$2" || { usage >&2; exit 2; }
    finish_mode=true
    release_version=$2
else
    (( $# >= 1 && $# <= 2 )) || { usage >&2; exit 2; }
    release_target=$1
    if (( $# == 2 )); then
        [[ $2 == "--execute" ]] || { usage >&2; exit 2; }
        execute=true
    fi

    case "$release_target" in
        patch|minor|major) ;;
        *) valid_version "$release_target" || { usage >&2; exit 2; } ;;
    esac
fi

require_environment

if [[ $finish_mode == true ]]; then
    finish_release "$release_version"
    exit 0
fi

[[ $(git branch --show-current) == "main" ]] || die "new releases must be started from the main branch"
fetch_main
[[ $(git rev-parse HEAD) == "$(git rev-parse refs/remotes/origin/main)" ]] || \
    die "main must be up to date with origin/main before releasing"

current_version=$(read_package_version)
valid_version "$current_version" || die "Cargo.toml must have a stable X.Y.Z package version"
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
release_branch="release/v$release_version"
check_tag_available "$release_tag"
check_branch_available "$release_branch"

printf 'Running release checks for %s (tag %s, PR branch %s)\n' "$release_target" "$release_tag" "$release_branch"
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked

cargo release version "$release_target" --no-confirm
if [[ $execute == false ]]; then
    printf '\nDry run complete. Execution will create %s, open a PR to main, wait for required CI, squash-merge, tag the merge commit, and publish %s.\n' "$release_branch" "$release_tag"
    printf 'Review the output, then run: %s %s --execute\n' "${0##*/}" "$release_target"
    exit 0
fi

git switch -c "$release_branch"
cargo release version "$release_target" --execute --no-confirm
cargo release commit --execute --no-confirm
[[ -z $(git status --porcelain) ]] || die "cargo-release left uncommitted changes on $release_branch"
git push --set-upstream origin "$release_branch"

pr_url=$(gh pr create --base main --head "$release_branch" \
    --title "chore: Release owl version $release_version" \
    --body "Automated release PR for owl $release_version. After merge, the release helper tags the merge commit and publishes the GitHub release.") || \
    die "could not create the release PR; after creating or merging it manually, resume with: ${0##*/} --finish $release_version"
printf 'Created release PR: %s\nWaiting for CI checks to appear...\n' "$pr_url"

# `gh pr view --json statusCheckRollup` works on every gh release; `gh pr checks
# --json` only exists in newer ones and fails outright on older installs.
#
# Only stdout is the count: gh also writes hints and notices to stderr, even
# when it succeeds, so stderr is kept apart and shown only if gh fails.
checks_seen=false
last_error=""
gh_stderr=$(mktemp) || die "could not create a temporary file"
trap 'rm -f "$gh_stderr"' EXIT
for ((attempt = 1; attempt <= 120; attempt++)); do
    if check_count=$(gh pr view "$pr_url" --json statusCheckRollup \
        --jq '.statusCheckRollup | length' 2>"$gh_stderr"); then
        last_error=""
        if [[ $check_count =~ ^[0-9]+$ ]] && (( check_count > 0 )); then
            checks_seen=true
            break
        fi
    else
        last_error=$(<"$gh_stderr")
    fi
    sleep 5
done
if [[ $checks_seen != true ]]; then
    [[ -z $last_error ]] || printf 'release: last gh error: %s\n' "$last_error" >&2
    die "timed out waiting for CI checks on $pr_url; after checks pass and the PR is merged, resume with: ${0##*/} --finish $release_version"
fi

gh pr checks "$pr_url" --watch --required || \
    die "required CI checks failed or were cancelled; after resolving checks and merging the PR, resume with: ${0##*/} --finish $release_version"
gh pr merge "$pr_url" --squash --delete-branch --subject "chore: Release owl version $release_version" || \
    die "could not merge the release PR; after merging it manually, resume with: ${0##*/} --finish $release_version"

git switch main >/dev/null || die "PR merged, but could not switch to main; resume with: ${0##*/} --finish $release_version"
finish_release "$release_version"