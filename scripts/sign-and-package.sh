#!/usr/bin/env bash
# ==============================================================================
# ThieftBlock — macOS Xcode Build, Code-Signing & Distribution Packaging Script
# Author: Zbigniew (Zbyszek) Zolkiewski (Team ID: 74K56878JF)
# ==============================================================================
# Usage:
#   ./scripts/sign-and-package.sh                        # Sign with Developer ID Application (Zolkiewski) + build DMG & ZIP
#   ./scripts/sign-and-package.sh --development          # Sign with Apple Development (Zolkiewski)
#   ./scripts/sign-and-package.sh --adhoc                # Ad-hoc local/CI build without Apple certificate
#   ./scripts/sign-and-package.sh --identity <SHA1>      # Sign with an explicit certificate SHA-1 or Common Name
#   ./scripts/sign-and-package.sh --notarize --keychain-profile "AC_PASSWORD"
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
PROJECT_PATH="${PROJECT_ROOT}/ThieftBlock.xcodeproj"
SCHEME="ThieftBlock"
ENTITLEMENTS="${PROJECT_ROOT}/ThieftBlock/ThieftBlock.entitlements"
DERIVED_DATA="${DERIVED_DATA:-/tmp/ThieftBlockReleaseBuild}"
DIST_DIR="${PROJECT_ROOT}/dist"

SIGN_MODE="developer-id"   # developer-id | development | adhoc | custom
CUSTOM_IDENTITY=""
DEFAULT_OWNER_REGEX="(Zbigniew|Zbyszek) Zolkiewski"
DEFAULT_TEAM_ID="74K56878JF"
USE_TIMESTAMP=1
DO_NOTARIZE=0
NOTARY_PROFILE=""
APPLE_ID=""
APPLE_PASSWORD=""
TEAM_ID="${DEFAULT_TEAM_ID}"
OVERRIDE_VERSION="${APP_VERSION:-}"
OVERRIDE_BUILD="${BUILD_NUMBER:-}"
UPDATE_BASE_URL="${UPDATE_BASE_URL:-https://saturn.onefellow.com/d}"
RELEASE_NOTES="${RELEASE_NOTES:-}"
UPDATE_SITE=1

usage() {
  cat <<EOF
Usage: $(basename "$0") [options]

Options:
  --developer-id                 Sign with "Developer ID Application: Zbigniew Zolkiewski (${DEFAULT_TEAM_ID})" (default)
  --development                  Sign with "Apple Development: Zbigniew Zolkiewski"
  --adhoc                        Ad-hoc sign ("-") for CI or machines without certificates
  --identity <SHA1|Name>         Explicit signing identity SHA-1 fingerprint or Common Name
  --team-id <TEAM_ID>            Apple Developer Team ID (default: ${DEFAULT_TEAM_ID})
  --version <X.Y.Z>              Override MARKETING_VERSION for this build (or set APP_VERSION env)
  --build-number <N>             Override CURRENT_PROJECT_VERSION for this build (or set BUILD_NUMBER env)
  --update-base-url <HTTPS_URL>  Base URL hosting DMG & thieftblock-latest.json (default: ${UPDATE_BASE_URL})
  --release-notes <TEXT>         Release notes embedded in dist/thieftblock-latest.json
  --no-site-update               Skip updating download links & version badges in docs/
  --no-timestamp                 Disable RFC-3161 secure timestamping (for offline builds)
  --notarize                     Submit signed DMG to Apple Notary Service and staple ticket
  --keychain-profile <PROFILE>   notarytool stored credential profile name
  --apple-id <EMAIL>             Apple ID email for notarytool (if not using --keychain-profile)
  --password <APP_PASSWORD>      App-specific password for notarytool
  -h, --help                     Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --developer-id) SIGN_MODE="developer-id"; shift ;;
    --development)  SIGN_MODE="development"; shift ;;
    --adhoc)        SIGN_MODE="adhoc"; USE_TIMESTAMP=0; shift ;;
    --identity)     SIGN_MODE="custom"; CUSTOM_IDENTITY="$2"; shift 2 ;;
    --team-id)      TEAM_ID="$2"; shift 2 ;;
    --version)      OVERRIDE_VERSION="${2#v}"; shift 2 ;;
    --build-number) OVERRIDE_BUILD="$2"; shift 2 ;;
    --update-base-url) UPDATE_BASE_URL="${2%/}"; shift 2 ;;
    --release-notes) RELEASE_NOTES="$2"; shift 2 ;;
    --no-site-update) UPDATE_SITE=0; shift ;;
    --no-timestamp) USE_TIMESTAMP=0; shift ;;
    --notarize)     DO_NOTARIZE=1; shift ;;
    --keychain-profile) NOTARY_PROFILE="$2"; shift 2 ;;
    --apple-id)     APPLE_ID="$2"; shift 2 ;;
    --password)     APPLE_PASSWORD="$2"; shift 2 ;;
    -h|--help)      usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 1 ;;
  esac
done

# Resolve unique 40-char SHA-1 certificate fingerprint from Keychain so duplicate
# Common Names in login.keychain-db never trigger codesign ambiguity errors.
resolve_signing_identity() {
  local pattern="$1"
  local identities
  identities="$(security find-identity -v -p codesigning 2>/dev/null || true)"

  local matches
  matches="$(echo "${identities}" | grep -E "${pattern}" || true)"
  if [[ -z "${matches}" ]]; then
    return 1
  fi

  # Pick the last listed matching valid SHA-1 (or newest certificate in keychain)
  local best_sha1=""
  local best_epoch=0

  while IFS= read -r line; do
    local sha1
    sha1="$(echo "${line}" | awk '{print $2}')"
    if [[ "${sha1}" =~ ^[0-9A-F]{40}$ ]]; then
      if [[ -z "${best_sha1}" ]]; then
        best_sha1="${sha1}"
      fi
      # Inspect certificate expiration epoch when possible to pick the furthest-expiring cert
      local pem
      pem="$(security find-certificate -a -Z -p 2>/dev/null | awk -v target="${sha1}" '
        /SHA-1 hash:/ { match_cert = ($3 == target) }
        match_cert && /-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/ { print }
      ' || true)"
      if [[ -n "${pem}" ]]; then
        local end_date
        end_date="$(echo "${pem}" | openssl x509 -noout -enddate 2>/dev/null | cut -d= -f2 || true)"
        if [[ -n "${end_date}" ]]; then
          local epoch
          epoch="$(date -j -f "%b %e %T %Y %Z" "${end_date}" "+%s" 2>/dev/null || echo 0)"
          if [[ "${epoch}" -ge "${best_epoch}" ]]; then
            best_epoch="${epoch}"
            best_sha1="${sha1}"
          fi
        fi
      fi
    fi
  done <<< "${matches}"

  if [[ -n "${best_sha1}" ]]; then
    echo "${best_sha1}"
    return 0
  fi
  return 1
}

SIGN_IDENTITY="-"
SIGN_LABEL="Ad-Hoc (-)"

case "${SIGN_MODE}" in
  developer-id)
    if SHA1="$(resolve_signing_identity "Developer ID Application:.*${DEFAULT_OWNER_REGEX}")"; then
      SIGN_IDENTITY="${SHA1}"
      SIGN_LABEL="$(security find-identity -v -p codesigning | grep "${SHA1}" | head -n1 | sed -E 's/^[[:space:]]*[0-9]+\)[[:space:]]+//')"
    elif SHA1="$(resolve_signing_identity "Apple Distribution:.*${DEFAULT_OWNER_REGEX}")"; then
      SIGN_IDENTITY="${SHA1}"
      SIGN_LABEL="$(security find-identity -v -p codesigning | grep "${SHA1}" | head -n1 | sed -E 's/^[[:space:]]*[0-9]+\)[[:space:]]+//')"
      USE_TIMESTAMP=0
    else
      echo "ERROR: Could not find 'Developer ID Application' certificate for Zbyszek/Zbigniew Zolkiewski in Keychain." >&2
      echo "Available code-signing identities:" >&2
      security find-identity -v -p codesigning >&2
      echo "Tip: Pass --development or --adhoc if building without Developer ID." >&2
      exit 1
    fi
    ;;
  development)
    if SHA1="$(resolve_signing_identity "Apple Development:.*${DEFAULT_OWNER_REGEX}")"; then
      SIGN_IDENTITY="${SHA1}"
      SIGN_LABEL="$(security find-identity -v -p codesigning | grep "${SHA1}" | head -n1 | sed -E 's/^[[:space:]]*[0-9]+\)[[:space:]]+//')"
      USE_TIMESTAMP=0
    else
      echo "ERROR: Could not find 'Apple Development' certificate for Zbyszek/Zbigniew Zolkiewski in Keychain." >&2
      exit 1
    fi
    ;;
  custom)
    SIGN_IDENTITY="${CUSTOM_IDENTITY}"
    SIGN_LABEL="Custom (${CUSTOM_IDENTITY})"
    ;;
  adhoc)
    SIGN_IDENTITY="-"
    SIGN_LABEL="Ad-Hoc (-)"
    ;;
esac

echo "==> ThieftBlock Distribution Builder"
echo "    Project      : ${PROJECT_PATH}"
echo "    Sign Mode    : ${SIGN_MODE}"
echo "    Identity     : ${SIGN_LABEL}"
echo "    Team ID      : ${TEAM_ID}"

# 1. Clean & Build Universal (arm64 + x86_64) Release Binary
rm -rf "${DERIVED_DATA}"
EXTRA_XCODE_ARGS=()
if [[ -n "${OVERRIDE_VERSION}" ]]; then
  EXTRA_XCODE_ARGS+=("MARKETING_VERSION=${OVERRIDE_VERSION}")
fi
if [[ -n "${OVERRIDE_BUILD}" ]]; then
  EXTRA_XCODE_ARGS+=("CURRENT_PROJECT_VERSION=${OVERRIDE_BUILD}")
fi

echo "==> Building Universal (arm64 + x86_64) Release ThieftBlock.app..."
xcodebuild \
  -project "${PROJECT_PATH}" \
  -scheme "${SCHEME}" \
  -configuration Release \
  -derivedDataPath "${DERIVED_DATA}" \
  ARCHS="arm64 x86_64" \
  ONLY_ACTIVE_ARCH=NO \
  CLANG_MODULE_CACHE_PATH="/tmp/clang-module-cache" \
  OTHER_SWIFT_FLAGS="-disable-sandbox" \
  CODE_SIGN_IDENTITY="-" \
  CODE_SIGN_STYLE=Manual \
  DEVELOPMENT_TEAM="${TEAM_ID}" \
  ENABLE_HARDENED_RUNTIME=YES \
  ${EXTRA_XCODE_ARGS[@]+"${EXTRA_XCODE_ARGS[@]}"} \
  clean build >/dev/null

BUILT_APP="${DERIVED_DATA}/Build/Products/Release/ThieftBlock.app"
if [[ ! -d "${BUILT_APP}" ]]; then
  echo "ERROR: Expected built app at ${BUILT_APP}" >&2
  exit 1
fi

VERSION="$(/usr/libexec/PlistBuddy -c "Print :CFBundleShortVersionString" "${BUILT_APP}/Contents/Info.plist")"
BUILD_NUM="$(/usr/libexec/PlistBuddy -c "Print :CFBundleVersion" "${BUILT_APP}/Contents/Info.plist")"
echo "    Version      : ${VERSION} (build ${BUILD_NUM})"

# Release must never honor test-host startup exceptions.
for executable in ThieftBlock thieftblock-guardd; do
  binary="${BUILT_APP}/Contents/MacOS/${executable}"
  if [[ ! -x "$binary" ]]; then
    echo "Missing required Release executable: $executable" >&2
    exit 1
  fi
  if LC_ALL=C /usr/bin/grep -aFq 'XCTestConfigurationFilePath' "$binary"; then
    echo "Release executable contains the XCTest host switch: $executable" >&2
    exit 1
  fi
done

# 2. Prepare Distribution Directory
mkdir -p "${DIST_DIR}"
STAGE_APP="${DIST_DIR}/ThieftBlock.app"
rm -rf "${STAGE_APP}"
ditto "${BUILT_APP}" "${STAGE_APP}"
xattr -cr "${STAGE_APP}" 2>/dev/null || true

# 3. Code-Sign Embedded Frameworks / Helpers Inside-Out, then Main App Bundle with Hardened Runtime
CODESIGN_ARGS=(--force --sign "${SIGN_IDENTITY}" --options runtime)
if [[ "${USE_TIMESTAMP}" -eq 1 && "${SIGN_IDENTITY}" != "-" ]]; then
  CODESIGN_ARGS+=(--timestamp)
else
  CODESIGN_ARGS+=(--timestamp=none)
fi

echo "==> Signing ThieftBlock.app (${SIGN_IDENTITY})..."
if [[ -f "${STAGE_APP}/Contents/MacOS/thieftblock-guardd" ]]; then
  HELPER_REQ_ARGS=(--identifier "pro.thieftblock.selfguard")
  if [[ "${SIGN_MODE}" == "developer-id" && "${SIGN_IDENTITY}" != "-" ]]; then
    HELPER_REQ_ARGS+=(--requirements "=designated => identifier \"pro.thieftblock.selfguard\" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ and certificate leaf[subject.OU] = \"${TEAM_ID}\"")
  fi
  if ! /usr/bin/codesign "${CODESIGN_ARGS[@]}" "${HELPER_REQ_ARGS[@]}" "${STAGE_APP}/Contents/MacOS/thieftblock-guardd" 2>/dev/null; then
    echo "    Warning: RFC-3161 timestamp server unreachable; retrying thieftblock-guardd without online timestamp..."
    CODESIGN_ARGS=(--force --sign "${SIGN_IDENTITY}" --options runtime --timestamp=none)
    /usr/bin/codesign "${CODESIGN_ARGS[@]}" "${HELPER_REQ_ARGS[@]}" "${STAGE_APP}/Contents/MacOS/thieftblock-guardd"
  fi
fi

if [[ -d "${STAGE_APP}/Contents/Frameworks" ]]; then
  while IFS= read -r -d '' nested; do
    if ! /usr/bin/codesign "${CODESIGN_ARGS[@]}" "${nested}" 2>/dev/null; then
      echo "    Warning: RFC-3161 timestamp server unreachable; retrying without online timestamp..."
      CODESIGN_ARGS=(--force --sign "${SIGN_IDENTITY}" --options runtime --timestamp=none)
      /usr/bin/codesign "${CODESIGN_ARGS[@]}" "${nested}"
    fi
  done < <(find "${STAGE_APP}/Contents/Frameworks" \( -name "*.dylib" -o -name "*.framework" \) -print0)
fi

# Bind the final signed helper bytes to the outer app signature.
GUARD_SHA="$(/usr/bin/shasum -a 256 "${STAGE_APP}/Contents/MacOS/thieftblock-guardd" | /usr/bin/awk '{print $1}')"
[[ "${#GUARD_SHA}" -eq 64 ]] || exit 1
/usr/bin/plutil -replace ThieftBlockGuardSHA256 -string "$GUARD_SHA" "${STAGE_APP}/Contents/Info.plist"

# Pin an explicit, canonical Designated Requirement on Developer ID builds so macOS `tccd`
# preserves Full Disk Access (`SystemPolicyAllFiles`) across app updates and certificate renewals.
APP_DESIGNATED_REQ_ARGS=()
if [[ "${SIGN_MODE}" == "developer-id" && "${SIGN_IDENTITY}" != "-" ]]; then
  APP_DESIGNATED_REQ_ARGS=(--requirements "=designated => identifier \"pro.thieftblock.macos\" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ and certificate leaf[subject.OU] = \"${TEAM_ID}\"")
fi

if ! /usr/bin/codesign "${CODESIGN_ARGS[@]}" ${APP_DESIGNATED_REQ_ARGS[@]+"${APP_DESIGNATED_REQ_ARGS[@]}"} --entitlements "${ENTITLEMENTS}" "${STAGE_APP}"; then
  if [[ "${USE_TIMESTAMP}" -eq 1 && "${SIGN_IDENTITY}" != "-" ]]; then
    echo "    Warning: RFC-3161 timestamp server unreachable; signing with --timestamp=none..."
    CODESIGN_ARGS=(--force --sign "${SIGN_IDENTITY}" --options runtime --timestamp=none)
    /usr/bin/codesign "${CODESIGN_ARGS[@]}" ${APP_DESIGNATED_REQ_ARGS[@]+"${APP_DESIGNATED_REQ_ARGS[@]}"} --entitlements "${ENTITLEMENTS}" "${STAGE_APP}"
  else
    exit 1
  fi
fi

echo "==> Verifying code signature & Mach-O universal architectures..."
/usr/bin/codesign --verify --deep --strict --verbose=2 "${STAGE_APP}"
/usr/bin/lipo -info "${STAGE_APP}/Contents/MacOS/ThieftBlock"
if [[ -f "${STAGE_APP}/Contents/MacOS/thieftblock-guardd" ]]; then
  /usr/bin/lipo -info "${STAGE_APP}/Contents/MacOS/thieftblock-guardd"
fi

# 4. Package Distributable ZIP Archive (for GitHub Releases)
ZIP_NAME="ThieftBlock-${VERSION}-macOS.zip"
ZIP_PATH="${DIST_DIR}/${ZIP_NAME}"
rm -f "${ZIP_PATH}"
echo "==> Creating ZIP archive: ${ZIP_PATH}"
ditto -c -k --sequesterRsrc --keepParent "${STAGE_APP}" "${ZIP_PATH}"

# 5. Package Distributable Drag-and-Drop DMG Disk Image & Sign DMG
DMG_NAME="ThieftBlock-${VERSION}-macOS.dmg"
DMG_PATH="${DIST_DIR}/${DMG_NAME}"
DMG_STAGING="$(mktemp -d /tmp/thieftblock-dmg.XXXXXX)"
rm -f "${DMG_PATH}"

echo "==> Creating signed DMG installer: ${DMG_PATH}"
ditto "${STAGE_APP}" "${DMG_STAGING}/ThieftBlock.app"
ln -s /Applications "${DMG_STAGING}/Applications"

if hdiutil create -volname "ThieftBlock ${VERSION}" -srcfolder "${DMG_STAGING}" -ov -format UDZO "${DMG_PATH}" >/dev/null 2>&1; then
  if [[ "${SIGN_IDENTITY}" != "-" ]]; then
    /usr/bin/codesign "${CODESIGN_ARGS[@]}" "${DMG_PATH}"
    /usr/bin/codesign --verify --verbose=2 "${DMG_PATH}"
  fi
else
  echo "    Note: hdiutil device creation unavailable in current environment; ZIP & signed .app created."
fi
rm -rf "${DMG_STAGING}"

# 6. Optional Apple Notarization & Ticket Stapling
if [[ "${DO_NOTARIZE}" -eq 1 ]]; then
  if [[ "${SIGN_IDENTITY}" == "-" ]]; then
    echo "ERROR: Cannot notarize an ad-hoc signed build. Use Developer ID Application." >&2
    exit 1
  fi
  TARGET_FOR_NOTARY="${DMG_PATH}"
  [[ ! -f "${TARGET_FOR_NOTARY}" ]] && TARGET_FOR_NOTARY="${ZIP_PATH}"

  echo "==> Submitting ${TARGET_FOR_NOTARY} to Apple Notary Service..."
  if [[ -n "${NOTARY_PROFILE}" ]]; then
    xcrun notarytool submit "${TARGET_FOR_NOTARY}" --keychain-profile "${NOTARY_PROFILE}" --wait
  elif [[ -n "${APPLE_ID}" && -n "${APPLE_PASSWORD}" ]]; then
    xcrun notarytool submit "${TARGET_FOR_NOTARY}" --apple-id "${APPLE_ID}" --team-id "${TEAM_ID}" --password "${APPLE_PASSWORD}" --wait
  else
    echo "ERROR: --notarize requires --keychain-profile <PROFILE> or --apple-id / --password." >&2
    exit 1
  fi

  if [[ -f "${DMG_PATH}" ]]; then
    xcrun stapler staple "${DMG_PATH}"
  fi
  xcrun stapler staple "${STAGE_APP}" || true
fi

# 7. Generate Auto-Update Manifest (`dist/thieftblock-latest.json`) & Cryptographic SHA-256 Checksums
MANIFEST_PATH="${DIST_DIR}/thieftblock-latest.json"
rm -f "${MANIFEST_PATH}"
if [[ -f "${DMG_PATH}" ]]; then
  DMG_SHA256="$(shasum -a 256 "${DMG_PATH}" | awk '{print $1}')"
  DMG_SIZE_BYTES="$(stat -f%z "${DMG_PATH}")"
  PUBLISHED_AT="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
  BUNDLE_ID="$(/usr/libexec/PlistBuddy -c "Print :CFBundleIdentifier" "${STAGE_APP}/Contents/Info.plist")"
  MIN_MACOS="$(/usr/libexec/PlistBuddy -c "Print :LSMinimumSystemVersion" "${STAGE_APP}/Contents/Info.plist" 2>/dev/null || echo "14.0")"
  EFFECTIVE_NOTES="${RELEASE_NOTES:-ThieftBlock ${VERSION} signed macOS security update.}"
  DOWNLOAD_URL="${UPDATE_BASE_URL%/}/${DMG_NAME}"

  /usr/bin/python3 - "${MANIFEST_PATH}" "${VERSION}" "${BUILD_NUM}" "${MIN_MACOS}" "${PUBLISHED_AT}" "${DOWNLOAD_URL}" "${DMG_SHA256}" "${DMG_SIZE_BYTES}" "${BUNDLE_ID}" "${TEAM_ID}" "${EFFECTIVE_NOTES}" <<'PYEOF'
import json, sys

(
    out_path,
    version,
    build_str,
    min_os,
    published_at,
    download_url,
    sha256,
    size_str,
    bundle_id,
    team_id,
    notes,
) = sys.argv[1:12]

manifest = {
    "schemaVersion": 1,
    "version": version,
    "buildNumber": int(build_str) if build_str.isdigit() else 1,
    "minimumSystemVersion": min_os,
    "publishedAt": published_at,
    "downloadURL": download_url,
    "sha256": sha256.lower(),
    "sizeBytes": int(size_str),
    "bundleIdentifier": bundle_id,
    "teamIdentifier": team_id,
    "releaseNotes": notes,
}

with open(out_path, "w", encoding="utf-8") as fh:
    json.dump(manifest, fh, indent=2)
    fh.write("\n")
PYEOF
  echo "==> Generated auto-update manifest: ${MANIFEST_PATH} (${DOWNLOAD_URL})"
  if [[ "${UPDATE_SITE}" -eq 1 ]]; then
    perl "${SCRIPT_DIR}/update-website.pl" "${VERSION}" "${UPDATE_BASE_URL%/}"
  fi
fi

CHECKSUM_FILE="${DIST_DIR}/SHA256SUMS.txt"
(
  cd "${DIST_DIR}"
  rm -f SHA256SUMS.txt
  for artifact in "${DMG_NAME}" "${ZIP_NAME}" "thieftblock-latest.json"; do
    if [[ -f "${artifact}" ]]; then
      shasum -a 256 "${artifact}" >> SHA256SUMS.txt
    fi
  done
)

echo ""
echo "==> Distribution Build Complete!"
ls -lh "${DIST_DIR}"
if [[ -f "${CHECKSUM_FILE}" ]]; then
  echo ""
  echo "==> SHA-256 Checksums (${CHECKSUM_FILE}):"
  cat "${CHECKSUM_FILE}"
fi
