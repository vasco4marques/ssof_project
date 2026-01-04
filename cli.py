#!/usr/bin/env python3
"""
CLI - Command Line Interface for the Python Static Taint Analyzer.

This module provides the main entry point for running the taint analyzer
from the command line.

Usage:
    python cli.py <slice.py> <patterns.json>
    
Output:
    Writes results to ./output/<slice_name>.output.json
"""

import ast
import os
import sys

from analyzer import TaintAnalyzer
from io_utils import load_patterns, format_output, write_output


def main():
    """Main entry point for the taint analyzer CLI."""
    if len(sys.argv) != 3:
        print(f"Usage: {sys.argv[0]} <slice.py> <patterns.json>", file=sys.stderr)
        print("\nArguments:", file=sys.stderr)
        print("  <slice.py>      Path to Python file containing the code slice", file=sys.stderr)
        print("  <patterns.json> Path to JSON file with vulnerability patterns", file=sys.stderr)
        sys.exit(1)
    
    slice_path = sys.argv[1]
    pattern_path = sys.argv[2]
    
    # Parse the slice
    with open(slice_path, 'r') as f:
        source_code = f.read()
    
    tree = ast.parse(source_code)
    
    # Load patterns
    patterns = load_patterns(pattern_path)
    
    # Analyze
    analyzer = TaintAnalyzer(patterns)
    vulnerabilities = analyzer.analyze(tree)
    
    # Format output
    output = format_output(vulnerabilities)
    
    # Create output directory if needed
    os.makedirs('./output', exist_ok=True)
    
    # Write output
    slice_name = os.path.basename(slice_path).replace('.py', '')
    output_path = f'./output/{slice_name}.output.json'
    
    write_output(output, output_path)


if __name__ == '__main__':
    main()

