#!/bin/sh
set -eu

cd "$(git rev-parse --show-toplevel)"

semver_re='^v[0-9]+\.[0-9]+\.[0-9]+$'

dirty() {
	if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
		printf '%s' ".dirty"
	fi
}

# A clean exact tag is a release. A dirty exact tag is still a unique prerelease.
exact_tag="$(git tag --points-at HEAD --sort=-version:refname | grep -E "$semver_re" | head -n 1 || true)"
if [ -n "$exact_tag" ]; then
	version="${exact_tag#v}"
	if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
		printf '%s-dirty\n' "$version"
	else
		printf '%s\n' "$version"
	fi
	exit 0
fi

base_tag="$(git tag --merged HEAD --sort=-version:refname | grep -E "$semver_re" | head -n 1 || true)"
sha="$(git rev-parse --short=12 HEAD)"

if [ -n "$base_tag" ]; then
	base="${base_tag#v}"
	commits="$(git rev-list --count "$base_tag..HEAD")"
	next="$(printf '%s' "$base" | awk -F. '{ printf "%s.%s.%d", $1, $2, $3 + 1 }')"
	printf '%s-dev.%s.g%s%s\n' "$next" "$commits" "$sha" "$(dirty)"
	exit 0
fi

commits="$(git rev-list --count HEAD)"
printf '0.0.0-dev.%s.g%s%s\n' "$commits" "$sha" "$(dirty)"
