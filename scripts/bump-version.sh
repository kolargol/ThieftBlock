#!/usr/bin/env bash
# ==============================================================================
# ThieftBlock — Semantic Version & Build Number Manager (Local + CI/CD)
# ==============================================================================
# Usage:
#   ./scripts/bump-version.sh --show                 # Print current version & build
#   ./scripts/bump-version.sh patch                  # 1.0.0 -> 1.0.1 (build +1)
#   ./scripts/bump-version.sh minor                  # 1.0.0 -> 1.1.0 (build +1)
#   ./scripts/bump-version.sh major                  # 1.0.0 -> 2.0.0 (build +1)
#   ./scripts/bump-version.sh build                  # Keep version, increment build +1
#   ./scripts/bump-version.sh 1.2.0 [--build 42]     # Set explicit version (and optional build)
#   ./scripts/bump-version.sh patch --commit --tag   # Bump, git commit, and create vX.Y.Z tag
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
PBXPROJ="${PROJECT_ROOT}/ThieftBlock.xcodeproj/project.pbxproj"
VERSION_FILE="${PROJECT_ROOT}/VERSION"

if [[ ! -f "${PBXPROJ}" ]]; then
  echo "ERROR: Cannot find ${PBXPROJ}" >&2
  exit 1
fi

CURRENT_VERSION="$(grep -m1 'MARKETING_VERSION =' "${PBXPROJ}" | sed -E 's/.*MARKETING_VERSION = ([^;]+);.*/\1/' | tr -d '[:space:]')"
CURRENT_BUILD="$(grep -m1 'CURRENT_PROJECT_VERSION =' "${PBXPROJ}" | sed -E 's/.*CURRENT_PROJECT_VERSION = ([^;]+);.*/\1/' | tr -d '[:space:]')"

usage() {
  cat <<EOF
Usage: $(basename "$0") <command|version> [options]

Current Version: ${CURRENT_VERSION} (build ${CURRENT_BUILD})

Commands:
  --show                   Print current version and build number
  --short                  Print only MARKETING_VERSION (e.g. ${CURRENT_VERSION})
  patch                    Bump patch version (X.Y.Z -> X.Y.Z+1) and increment build
  minor                    Bump minor version (X.Y.Z -> X.Y+1.0) and increment build
  major                    Bump major version (X.Y.Z -> X+1.0.0) and increment build
  build                    Increment build number only (keep ${CURRENT_VERSION})
  <X.Y.Z>                  Set explicit semantic version (e.g. 1.2.0 or v1.2.0)

Options:
  --build <N>              Set explicit integer/CI build number instead of auto-incrementing
  --commit                 Commit updated VERSION, Xcode project and website downloads
  --tag                    Create annotated git tag v<VERSION> (implies --commit)
  -h, --help               Show this help message
EOF
}

if [[ $# -eq 0 ]]; then
  usage
  exit 0
fi

ACTION=""
EXPLICIT_BUILD=""
DO_COMMIT=0
DO_TAG=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --show)
      echo "${CURRENT_VERSION} (build ${CURRENT_BUILD})"
      exit 0
      ;;
    --short)
      echo "${CURRENT_VERSION}"
      exit 0
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    --build)
      EXPLICIT_BUILD="$2"
      shift 2
      ;;
    --commit)
      DO_COMMIT=1
      shift
      ;;
    --tag)
      DO_COMMIT=1
      DO_TAG=1
      shift
      ;;
    patch|minor|major|build)
      ACTION="$1"
      shift
      ;;
    v[0-9]*|[0-9]*)
      ACTION="${1#v}"
      shift
      ;;
    *)
      echo "ERROR: Unknown argument '$1'" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ -z "${ACTION}" ]]; then
  echo "ERROR: Specify patch, minor, major, build, --show, or an explicit X.Y.Z version." >&2
  exit 1
fi

IFS='.' read -r MAJ MIN PAT <<< "${CURRENT_VERSION}"
MAJ="${MAJ:-1}"
MIN="${MIN:-0}"
PAT="${PAT%%-*}"
PAT="${PAT:-0}"

NEW_VERSION="${CURRENT_VERSION}"
case "${ACTION}" in
  major)
    NEW_VERSION="$((MAJ + 1)).0.0"
    ;;
  minor)
    NEW_VERSION="${MAJ}.$((MIN + 1)).0"
    ;;
  patch)
    NEW_VERSION="${MAJ}.${MIN}.$((PAT + 1))"
    ;;
  build)
    NEW_VERSION="${CURRENT_VERSION}"
    ;;
  *)
    if [[ ! "${ACTION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
      echo "ERROR: Invalid semantic version '${ACTION}' (expected X.Y.Z)" >&2
      exit 1
    fi
    NEW_VERSION="${ACTION}"
    ;;
esac

if [[ -n "${EXPLICIT_BUILD}" ]]; then
  if [[ ! "${EXPLICIT_BUILD}" =~ ^[0-9]+(\.[0-9]+)*$ ]]; then
    echo "ERROR: Invalid --build '${EXPLICIT_BUILD}' (expected numeric build identifier)" >&2
    exit 1
  fi
  NEW_BUILD="${EXPLICIT_BUILD}"
else
  if [[ "${CURRENT_BUILD}" =~ ^[0-9]+$ ]]; then
    NEW_BUILD="$((CURRENT_BUILD + 1))"
  else
    NEW_BUILD="1"
  fi
fi

UPDATE_BASE_URL="${UPDATE_BASE_URL:-}"
perl "${SCRIPT_DIR}/update-website.pl" "${NEW_VERSION}" "${UPDATE_BASE_URL%/}"

# Update MARKETING_VERSION and CURRENT_PROJECT_VERSION across Xcode project configurations
perl -pi -e "s/MARKETING_VERSION = [^;]+;/MARKETING_VERSION = ${NEW_VERSION};/g" "${PBXPROJ}"
perl -pi -e "s/CURRENT_PROJECT_VERSION = [^;]+;/CURRENT_PROJECT_VERSION = ${NEW_BUILD};/g" "${PBXPROJ}"
printf '%s\n' "${NEW_VERSION}" > "${VERSION_FILE}"

echo "==> Bumped ThieftBlock version: ${CURRENT_VERSION} (build ${CURRENT_BUILD}) -> ${NEW_VERSION} (build ${NEW_BUILD})"

if [[ "${DO_COMMIT}" -eq 1 ]]; then
  release_files=("${VERSION_FILE}" "${PBXPROJ}" docs/index.html docs/app.js)
  git -C "${PROJECT_ROOT}" add -- "${release_files[@]}"
  git -C "${PROJECT_ROOT}" commit -m "Bump version to ${NEW_VERSION} (build ${NEW_BUILD})" -- "${release_files[@]}"
  echo "==> Committed version bump."
fi

if [[ "${DO_TAG}" -eq 1 ]]; then
  TAG_NAME="v${NEW_VERSION}"
  git -C "${PROJECT_ROOT}" tag -a "${TAG_NAME}" -m "ThieftBlock ${NEW_VERSION}"
  echo "==> Created git tag ${TAG_NAME} (push with: git push origin main --tags)"
fi
