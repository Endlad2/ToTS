#!/bin/bash
# Build script for dion-auth binary
# Outputs binaries for Windows, Linux, macOS

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUTPUT_DIR="$SCRIPT_DIR/../dist/dion-auth"
VERSION="${VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo 'dev')}"

mkdir -p "$OUTPUT_DIR"

echo "Building dion-auth version $VERSION"

# Build for current platform first (for testing)
echo "Building for current platform..."
go build -ldflags="-s -w -X main.version=$VERSION" -o "$OUTPUT_DIR/dion-auth" .

# Cross-compile for all platforms
echo "Building for Windows (amd64)..."
GOOS=windows GOARCH=amd64 go build -ldflags="-s -w -X main.version=$VERSION" -o "$OUTPUT_DIR/dion-auth-windows-amd64.exe" .

echo "Building for Linux (amd64)..."
GOOS=linux GOARCH=amd64 go build -ldflags="-s -w -X main.version=$VERSION" -o "$OUTPUT_DIR/dion-auth-linux-amd64" .

echo "Building for Linux (arm64)..."
GOOS=linux GOARCH=arm64 go build -ldflags="-s -w -X main.version=$VERSION" -o "$OUTPUT_DIR/dion-auth-linux-arm64" .

echo "Building for macOS (amd64)..."
GOOS=darwin GOARCH=amd64 go build -ldflags="-s -w -X main.version=$VERSION" -o "$OUTPUT_DIR/dion-auth-darwin-amd64" .

echo "Building for macOS (arm64)..."
GOOS=darwin GOARCH=arm64 go build -ldflags="-s -w -X main.version=$VERSION" -o "$OUTPUT_DIR/dion-auth-darwin-arm64" .

echo ""
echo "Build complete! Binaries in $OUTPUT_DIR:"
ls -la "$OUTPUT_DIR"