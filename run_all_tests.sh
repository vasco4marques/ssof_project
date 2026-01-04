#!/bin/bash

# Run the taint analyzer on all test slices
# Usage: ./run_all_tests.sh

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

# Create output directory if it doesn't exist
mkdir -p output

echo "Running taint analyzer on all slices..."
echo "========================================="

# Find all .py files in slices directories (excluding __pycache__)
for slice_py in specification/slices/*/*.py; do
    # Skip if no files found
    [ -e "$slice_py" ] || continue
    
    # Get the base name without extension
    slice_name=$(basename "$slice_py" .py)
    slice_dir=$(dirname "$slice_py")
    
    # Pattern file should have the same name with .patterns.json extension
    pattern_file="${slice_dir}/${slice_name}.patterns.json"
    
    # Check if pattern file exists
    if [ -f "$pattern_file" ]; then
        echo -n "Processing $slice_name... "
        python3 py_analyser.py "$slice_py" "$pattern_file"
        
        # Check if output was created
        if [ -f "output/${slice_name}.output.json" ]; then
            echo "OK"
        else
            echo "FAILED (no output)"
        fi
    else
        echo "Skipping $slice_name (no pattern file)"
    fi
done

echo ""
echo "========================================="
echo "Done! Outputs are in ./output/"
echo ""

# Optional: Compare with expected outputs
if [ "$1" == "--compare" ]; then
    echo "Comparing with expected outputs..."
    echo "========================================="
    
    pass_count=0
    fail_count=0
    
    for slice_py in specification/slices/*/*.py; do
        [ -e "$slice_py" ] || continue
        
        slice_name=$(basename "$slice_py" .py)
        slice_dir=$(dirname "$slice_py")
        expected_file="${slice_dir}/${slice_name}.output.json"
        actual_file="output/${slice_name}.output.json"
        
        if [ -f "$expected_file" ] && [ -f "$actual_file" ]; then
            # Compare JSON content (normalized)
            if python3 -c "
import json
import sys

with open('$actual_file') as f:
    actual = json.load(f)
with open('$expected_file') as f:
    expected = json.load(f)

# Remove vulnerability names for comparison (ordering can differ)
for d in [actual, expected]:
    for v in d:
        v.pop('vulnerability', None)

# Sort for comparison
actual_sorted = sorted(actual, key=lambda x: str(x))
expected_sorted = sorted(expected, key=lambda x: str(x))

sys.exit(0 if actual_sorted == expected_sorted else 1)
" 2>/dev/null; then
                echo "PASS: $slice_name"
                ((pass_count++))
            else
                echo "FAIL: $slice_name"
                ((fail_count++))
            fi
        fi
    done
    
    echo ""
    echo "========================================="
    echo "Results: $pass_count passed, $fail_count failed"
fi

