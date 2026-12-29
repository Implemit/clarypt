# shellcheck shell=bash
# Signs macOS programs as IMPLEMIT PTY LTD and has Apple check them (notarisation), so a Mac
# starts one that was downloaded with a browser. Sourced by the release workflow.
#
# Before sign_for_macos, set NOTARY_AUTH to the options that sign `xcrun notarytool` in to Apple.
#
# Apple's approval cannot be attached to a single program, only to an app, a disk image or an
# installer. A Mac asks Apple about it when it first starts the program, so a machine without
# internet access still has to clear the download mark (`xattr -c`).

# Fixed here, so that a certificate of another company on the same Mac is never used. It is not
# secret: every signed program shows it.
APPLE_TEAM_ID=X9DAQ9YCC9

# The fingerprint of Implemit's certificate, or nothing.
apple_identity() {
  security find-identity -v -p codesigning \
    | awk -v team="($APPLE_TEAM_ID)" '/"Developer ID Application: / && index($0, team) {id = $2} END {print id}'
}

# sign_for_macos IDENTIFIER PROGRAM...
# Signs each program in place, sends them to Apple together and waits for the answer.
sign_for_macos() {
  local identifier=$1 identity work program answer id n=0
  shift
  identity=$(apple_identity)
  if [ -z "$identity" ]; then
    echo "No Developer ID Application certificate of team $APPLE_TEAM_ID in the keychain" >&2
    return 1
  fi
  work=$(mktemp -d)
  for program in "$@"; do
    codesign --force --timestamp --options runtime --identifier "$identifier" \
      --sign "$identity" "$program" || return 1
    n=$((n + 1))
    mkdir "$work/$n" && cp "$program" "$work/$n/" || return 1
  done
  (cd "$work" && zip -qr programs.zip [0-9]*) || return 1
  # The status decides, whatever the command's exit code says.
  answer=$(xcrun notarytool submit "$work/programs.zip" "${NOTARY_AUTH[@]}" \
    --wait --timeout 30m --output-format json) || true
  rm -rf "$work"
  if [ "$(jq -r '.status? // empty' <<<"$answer" 2>/dev/null)" != Accepted ]; then
    echo "Apple did not approve the macOS builds: $answer" >&2
    id=$(jq -r '.id? // empty' <<<"$answer" 2>/dev/null) || true
    [ -z "$id" ] || xcrun notarytool log "$id" "${NOTARY_AUTH[@]}" >&2 || true
    return 1
  fi
  for program in "$@"; do
    check_macos_approval "$program" || return 1
  done
}

# Whether Apple has published its approval of the program with this fingerprint. The same lookup
# as `xcrun stapler` makes, which itself refuses a single program.
apple_ticket() {
  curl -fsS --max-time 20 -H 'Content-Type: application/json' \
    -d "{\"records\":[{\"recordName\":\"2/2/$1\"}]}" \
    https://api.apple-cloudkit.com/database/1/com.apple.gk.ticket-delivery/production/public/records/lookup \
    | jq -e '.records[0].fields.signedTicket' >/dev/null
}

# Checks one program the way a customer's Mac does: signed by Implemit, and approved. Apple
# publishes an approval some seconds after it accepts a program. macOS remembers a "no", so it is
# only asked once the approval is there.
check_macos_approval() {
  local rule hash try
  hash=$(codesign -dvvv "$1" 2>&1 | sed -n 's/^CDHash=//p')
  for try in $(seq 1 30); do
    apple_ticket "$hash" 2>/dev/null && break
    if [ "$try" = 30 ]; then
      echo "Apple has not published its approval of $1 after 5 minutes" >&2
      return 1
    fi
    sleep "${APPLE_RETRY_SECS:-10}"
  done
  rule="=anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.13] exists"
  rule+=" and certificate leaf[subject.OU] = \"$APPLE_TEAM_ID\" and notarized"
  if ! codesign --verify --strict --check-notarization -R "$rule" "$1"; then
    echo "macOS does not accept $1 as signed by Implemit and approved by Apple" >&2
    return 1
  fi
  echo "Signed by Implemit and approved by Apple: $1"
}
