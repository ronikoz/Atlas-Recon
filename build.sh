#!/bin/bash
# Build the Atlas-Recon binary. Commands run in Go; Python is not required.

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "Building Atlas-Recon..."
go build -o ct ./cmd/ct

BINARY_SIZE=$(du -h ct | cut -f1)
echo "Build successful"
echo "Binary size: $BINARY_SIZE"
echo "Location: $SCRIPT_DIR/ct"
echo
echo "  $SCRIPT_DIR/ct --help"
echo "  $SCRIPT_DIR/ct gui"
