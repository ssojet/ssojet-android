#!/usr/bin/env bash
# Runs ./gradlew inside a pinned Android SDK image, so nothing but Docker is
# needed on the host. Usage: scripts/docker-gradle.sh <gradle args...>
#   SSOJET_ANDROID_IMAGE  override the image (default below, pinned by digest)
#   SSOJET_GRADLE_HOME    Gradle cache on the host (default ~/.cache/ssojet-android-gradle)
set -euo pipefail

IMAGE="${SSOJET_ANDROID_IMAGE:-ghcr.io/cirruslabs/android-sdk:36@sha256:f9b3ea9ed2b5fc9522adae82c7b4622ab7aa54207ef532c8e615a347dca08f31}"
GRADLE_HOME="${SSOJET_GRADLE_HOME:-$HOME/.cache/ssojet-android-gradle}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$GRADLE_HOME"

# The image ships API 36; the SDK compiles against API 37.2. Install it as root,
# then run Gradle as the calling user so build outputs are not root-owned.
exec docker run --rm \
  -e HOME=/tmp \
  -e GRADLE_USER_HOME=/gradle-home \
  -v "$GRADLE_HOME:/gradle-home" \
  -v "$ROOT:/workspace" \
  -w /workspace \
  "$IMAGE" bash -c '
    yes | sdkmanager --install "platforms;android-37.2" "build-tools;37.0.0" >/dev/null
    exec setpriv --reuid='"$(id -u)"' --regid='"$(id -g)"' --clear-groups ./gradlew --no-daemon "$@"
  ' gradle "$@"
