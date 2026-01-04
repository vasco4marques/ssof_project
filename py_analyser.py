#!/usr/bin/env python3
"""
Python Static Taint Analyzer for Security Vulnerability Detection.

This is the main entry point that maintains backward compatibility.
The implementation is split into separate modules:
  - taint_domain.py: Core data structures (TaintInfo, VariableState, Pattern, etc.)
  - analyzer.py: TaintAnalyzer class with analysis logic
  - io_utils.py: File I/O and output formatting
  - cli.py: Command-line interface

Usage:
    python py_analyser.py <slice.py> <patterns.json>
"""

# Re-export all public APIs for backward compatibility
from taint_domain import (
    SourceInfo,
    SanitizerInfo,
    FlowEntry,
    Pattern,
    TaintInfo,
    Vulnerability,
    VariableState,
)

from analyzer import TaintAnalyzer

from io_utils import (
    load_patterns,
    format_output,
    write_output,
)

from cli import main


if __name__ == '__main__':
    main()
