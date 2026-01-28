#!/bin/bash
# Run tests locally using Docker
# Usage: ./scripts/test-local.sh [java_version]
# Example: ./scripts/test-local.sh 17

set -e

JAVA_VERSION="${1:-17}"
PROJECT_DIR="$(cd "$(dirname "$0")/.." && pwd)"

echo "Running ML-KEM tests with Java $JAVA_VERSION..."
echo "Project directory: $PROJECT_DIR"

docker run --rm \
    -v "$PROJECT_DIR:/app" \
    -w /app \
    eclipse-temurin:${JAVA_VERSION}-jdk \
    bash -c "
        chmod +x gradlew && \
        ./gradlew clean test --no-daemon && \
        echo '' && \
        echo '✅ All tests passed!'
    "
