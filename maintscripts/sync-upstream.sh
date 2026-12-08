#!/usr/bin/env bash
#
# Script to sync changes from upstream to -portable
#
# This script is under the same licence as gameoftrees itself.

PORTABLE_BRANCH="portable"

die()
{
	echo "$@" >&2
	exit 1
}

# Wrap the nproc command found on Linux, to return the number of CPU cores.
# On non-Linux systems, the same value can be found via sysctl.  For
# everything else, just return "1".
nproc()
{
	NPROCCMD="nproc"

	command "$NPROCCMD" >/dev/null 2>&1 || {
		NPROCCMD="sysctl -n hw.ncpu"
	}

	result="$(eval command $NPROCCMD)"
	[ -z "$result" -o "$result" -le 0 ] && result="1"

	echo "$result"
}

case "${1:-}" in
--continue)
	[ "$#" -eq 1 ] || die "Usage: $0 [--continue]"
	[ "$(git symbolic-ref --quiet --short HEAD)" = syncup ] || \
		die "Run --continue on the syncup branch"
	if target=$(git rev-parse --verify -q MERGE_HEAD); then
		[ "$target" = "$(git rev-parse main)" ] && \
			[ "$(git rev-parse HEAD)" = "$(git rev-parse "$PORTABLE_BRANCH")" ] || \
			die "Branches changed during the sync; inspect them before continuing"
	else
		# Allow a manually committed merge, followed by portable fixes.
		# Require exactly the merge this sync would have created.
		merge=$(git rev-list --first-parent --merges "$PORTABLE_BRANCH..HEAD") || \
			die "Couldn't find the upstream merge"
		[ -n "$merge" ] && \
			[ "$(git show -s --format=%P "$merge")" = \
			  "$(git rev-parse "$PORTABLE_BRANCH") $(git rev-parse main)" ] || \
			die "No matching upstream merge to continue; inspect syncup, main and $PORTABLE_BRANCH"
	fi
	[ -z "$(git diff --name-only --diff-filter=U)" ] && git diff --quiet || \
		die "Resolve and stage all changes before continuing"
	;;
'')
[ "$#" -eq 0 ] || die "Usage: $0 [--continue]"
[ -z "$(git status --porcelain)" ] || die "Working tree is not clean"
if git rev-parse --verify -q MERGE_HEAD >/dev/null; then
	die "A merge is in progress; use --continue or git merge --abort"
fi

echo "Updating main from upstream..."

# Update our copy of main
git checkout -q main && \
git fetch -q -n gh >/dev/null 2>&1 && \
git fetch -q -n upstream >/dev/null 2>&1 && \
git reset -q --hard upstream/main || {
	die "Couldn't fetch from main and reset to that branch"
}

# Gather a list of upstream commits not yet merged into portable.
# Don't proceed with no commits.
commitc="$(git rev-list --count "$PORTABLE_BRANCH..main")" || \
	die "Couldn't list upstream commits"
[ -z "$commitc" -o "$commitc" -eq 0 ] && {
	echo "All commits uptodate.  Nothing to merge"
	exit
}

# Create a branch from $PORTABLE_BRANCH (which is where the result of the
# merge will ultimately end up, but we do this work on a topic branch
# so that we can perform CI on it, and not break the $PORTABLE_BRANCH branch.

echo "Creating sync branch..."
if git show-ref --verify --quiet refs/heads/syncup; then
	git merge-base --is-ancestor syncup "$PORTABLE_BRANCH" || \
		die "syncup contains unmerged work; finish or rename it before syncing"
	git branch -q -D syncup || die "Couldn't remove old syncup branch"
fi
git checkout -q "$PORTABLE_BRANCH" && git checkout -q -b syncup || {
	die "Can't checkout syncup branch"
}

echo "The following ($commitc) commits will be merged..."
git log --oneline "$PORTABLE_BRANCH..main"

read -r -p "Proceed? [Y/n]: " resp || exit 1

[ "$resp" = "N" -o "$resp" = "n" ] && exit

# Leave the merge open until the portable cleanup and build succeed.
git merge --no-ff --no-commit --no-rerere-autoupdate main || \
	die "Resolve and stage conflicts, then run $0 --continue; or git merge --abort"
	;;
*) die "Usage: $0 [--continue]" ;;
esac

{
	# Sanity-check header files which are found portably and remove them.
	for h in 'sys\/queue.h' 'ssl\.h' 'endian\.h'
	do
		# Use git's pathspec notation to exclude matching on files
		# where we *want* to keep those headers.
		git grep -Li "$h" -- \
			':!maintscripts/**' \
			':!configure.ac' \
			':!gotweb/parse.y' \
			':!include/got_compat.h' | \
			while read file
			do
				sed -i -e "/$h/d" "$file"
			done
	done

	echo "Performing sanity build..."
	./autogen.sh >/dev/null 2>&1 && \
	./configure >/dev/null 2>&1  && \
	make -j $(nproc) >/dev/null 2>&1 && {
		echo "   Passed!"
		if git rev-parse --verify -q MERGE_HEAD >/dev/null || \
		    ! git diff --quiet HEAD; then
			echo "Committing upstream merge and portable changes..."
			git commit -am "portable: merge upstream" || die "Couldn't commit merge"
		fi
		echo "...Merging branch to $PORTABLE_BRANCH"
		git checkout "$PORTABLE_BRANCH" && git merge --ff-only - && {
			echo "Pushing to GH..."
			git push gh || die "Couldn't push $PORTABLE_BRANCH to GH"
			git checkout main && \
			git push gh || die "Couldn't push main to GH"
		}
	} || die "Build failed; fix and stage changes, then run $0 --continue"
}

echo "Wait for Cirrus-CI..."
echo "Then push main and $PORTABLE_BRANCH to origin"
