#!/bin/sh
# Copy the repo's git hooks into this clone. Run once after cloning.
# The hooks are copied (not linked through core.hooksPath) so they stay in
# force on every branch, including ones that predate the hook.
set -e
root="$(git rev-parse --show-toplevel)"
cp "$root/.githooks/pre-push" "$root/.git/hooks/pre-push"
chmod +x "$root/.git/hooks/pre-push"
echo "Installed pre-push hook: direct pushes to main are blocked."
