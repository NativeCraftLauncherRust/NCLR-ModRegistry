#!/usr/bin/env bash
set -euo pipefail

REGISTRY_INDEX_WORKTREE="$RUNNER_TEMP/registry-index"
REGISTRY_PUBLICATION_PLAN="$RUNNER_TEMP/registry-plan.json"
REGISTRY_BOOTSTRAP_FILE="$RUNNER_TEMP/registry-bootstrap"
signing_key=${REGISTRY_SIGNING_KEY:-}
unset REGISTRY_SIGNING_KEY

require_main_tip() {
  local current
  current=$(git ls-remote --exit-code origin refs/heads/main | cut -f1)
  if [[ "$current" != "$GITHUB_SHA" ]]; then
    echo 'The source commit is no longer the main tip. Run publication against the latest main.' >&2
    exit 1
  fi
}

source_time=$(git show -s --format=%cI HEAD)
generated_at=$(python -c 'from datetime import datetime, timezone; import sys; print(datetime.fromisoformat(sys.argv[1]).astimezone(timezone.utc).isoformat().replace("+00:00", "Z"))' "$source_time")
release_args=(--index "$REGISTRY_INDEX_WORKTREE/index" --plan "$REGISTRY_PUBLICATION_PLAN" --generated-at "$generated_at")

case "${1:-}" in
  prepare)
    require_main_tip
    if git ls-remote --exit-code origin refs/heads/index >/dev/null; then
      git fetch --no-tags --depth=1 --no-recurse-submodules origin refs/heads/index
      git worktree add --detach "$REGISTRY_INDEX_WORKTREE" FETCH_HEAD
      test -f "$REGISTRY_INDEX_WORKTREE/index/root.json"
    else
      result=$?
      if [[ "$result" != 2 || "$REGISTRY_BOOTSTRAP_REQUESTED" != true || "$REGISTRY_ALLOW_BOOTSTRAP" != true ]]; then
        echo 'Missing index branch or failed lookup. Bootstrap requires explicit protected authorization.' >&2
        exit 1
      fi
      git init -b index "$REGISTRY_INDEX_WORKTREE"
      git -C "$REGISTRY_INDEX_WORKTREE" remote add origin "$GITHUB_SERVER_URL/$GITHUB_REPOSITORY"
      : > "$REGISTRY_BOOTSTRAP_FILE"
    fi
    if [[ -f "$REGISTRY_BOOTSTRAP_FILE" ]]; then
      release_args+=(--bootstrap)
    fi
    python scripts/registry.py prepare-publication "${release_args[@]}"
    ;;
  publish)
    require_main_tip
    if [[ -f "$REGISTRY_BOOTSTRAP_FILE" ]]; then
      release_args+=(--bootstrap)
    fi
    # Only the signer process receives the private seed.
    REGISTRY_SIGNING_KEY="$signing_key" env -u REGISTRY_INDEX_PUSH_TOKEN python scripts/registry.py publish "${release_args[@]}"
    unset signing_key
    git -C "$REGISTRY_INDEX_WORKTREE" add -- index
    if git -C "$REGISTRY_INDEX_WORKTREE" diff --cached --quiet; then
      exit 0
    fi
    git -C "$REGISTRY_INDEX_WORKTREE" -c user.name='github-actions[bot]' \
      -c user.email='41898282+github-actions[bot]@users.noreply.github.com' \
      commit -m "Registry snapshot from $GITHUB_SHA"
    require_main_tip
    auth_script=$(mktemp)
    trap 'rm -f "$auth_script"' EXIT
    cat > "$auth_script" <<'ASKPASS'
#!/usr/bin/env bash
case "$1" in
  Username*) printf '%s\n' 'x-access-token' ;;
  Password*) printf '%s\n' "$REGISTRY_INDEX_PUSH_TOKEN" ;;
  *) exit 1 ;;
esac
ASKPASS
    chmod 700 "$auth_script"
    GIT_ASKPASS="$auth_script" GIT_TERMINAL_PROMPT=0 LC_ALL=C \
      git -C "$REGISTRY_INDEX_WORKTREE" -c credential.helper= push origin HEAD:refs/heads/index
    ;;
  *)
    echo 'Usage: publish_actions.sh prepare|publish' >&2
    exit 2
    ;;
esac
