#!/bin/sh
# Checks that the AI Software Factory tooling, installed once per agent
# harness, has not drifted between its copies:
#   .claude/   Claude Code    (agents/<name>.md, skills/factory/)
#   .agents/   Antigravity    (agents/<name>/agent.md, skills/factory/)
#   .pi/       pi             (agents/<name>.md; it reads .agents/skills)
# The skill folders must be identical, and every agent's instructions must
# match the skill's harness-neutral copy (skills/factory/agents/<name>.md);
# only the frontmatter, which names each harness's tools, may differ.
# Edit the skill's copy, reinstall or copy the body to the others, then run
# this script. It exits 1 and names each file that differs.
set -eu

cd "$(dirname "$0")/.."
status=0

if ! diff -r .claude/skills/factory .agents/skills/factory >/dev/null; then
	echo "drift: .claude/skills/factory and .agents/skills/factory differ:" >&2
	diff -rq .claude/skills/factory .agents/skills/factory >&2 || true
	status=1
fi

# body prints a file without its leading --- frontmatter --- block and
# without blank lines right after it.
body() {
	awk 'done { print; next } /^---$/ { fences++; if (fences == 2) { skipping = 1 }; next }
	     fences >= 2 && skipping && /^[[:space:]]*$/ { next }
	     fences >= 2 { skipping = 0; done = 1; print }' "$1"
}

for neutral in .claude/skills/factory/agents/*.md; do
	name=$(basename "$neutral" .md)
	for copy in ".claude/agents/$name.md" ".pi/agents/$name.md" ".agents/agents/$name/agent.md"; do
		if [ ! -f "$copy" ]; then
			echo "drift: $copy is missing" >&2
			status=1
		elif [ "$(body "$neutral")" != "$(body "$copy")" ]; then
			echo "drift: $copy differs from $neutral (outside its frontmatter)" >&2
			status=1
		fi
	done
done

[ "$status" = 0 ] && echo "agent tooling copies are in sync"
exit "$status"
