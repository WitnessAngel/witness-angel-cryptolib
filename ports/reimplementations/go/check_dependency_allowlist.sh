#!/usr/bin/env bash
# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Fails when the build graph of the Go flightbox encryptor (the packages compiled for the library, the tools and the
# tests) contains a package of a module that dependency_allowlist.txt does not list (design D4), naming each module.

set -euo pipefail

module_directory="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$module_directory"

main_module="$(go list -m)"
allowed_modules="$(grep -v '^[[:space:]]*#' dependency_allowlist.txt | awk 'NF { print $1 }' | sort -u)"
used_modules="$(go list -deps -test -f '{{with .Module}}{{.Path}}{{end}}' ./... | sort -u)"

unlisted_modules=""
while IFS= read -r used_module; do
    if [ -z "$used_module" ] || [ "$used_module" = "$main_module" ]; then
        continue
    fi
    if ! printf '%s\n' "$allowed_modules" | grep -qxF -- "$used_module"; then
        unlisted_modules="$unlisted_modules $used_module"
    fi
done <<< "$used_modules"

if [ -n "$unlisted_modules" ]; then
    for unlisted_module in $unlisted_modules; do
        echo "check_dependency_allowlist: module $unlisted_module is in the build graph but not in dependency_allowlist.txt" >&2
    done
    exit 1
fi
echo "check_dependency_allowlist: every module of the build graph is allowed: $(printf '%s\n' "$used_modules" | grep -vxF -- "$main_module" | tr '\n' ' ')"
