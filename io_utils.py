"""
I/O Utilities - File loading and output formatting.

This module handles reading vulnerability patterns from JSON files
and formatting analysis results for output.
"""

import json
from typing import List, Dict, Any, Tuple

from taint_domain import Pattern, Vulnerability, SanitizerInfo


def load_patterns(pattern_file: str) -> List[Pattern]:
    """Load vulnerability patterns from a JSON file.
    
    Args:
        pattern_file: Path to the JSON file containing patterns
        
    Returns:
        List of Pattern objects
        
    Raises:
        FileNotFoundError: If the pattern file doesn't exist
        json.JSONDecodeError: If the file is not valid JSON
        KeyError: If required fields are missing from pattern definitions
    """
    with open(pattern_file, 'r') as f:
        data = json.load(f)
    
    patterns = []
    for p in data:
        pattern = Pattern(
            name=p['vulnerability'],
            sources=set(p.get('sources', [])),
            sanitizers=set(p.get('sanitizers', [])),
            sinks=set(p.get('sinks', [])),
            implicit=p.get('implicit', 'no') == 'yes'
        )
        patterns.append(pattern)
    
    return patterns


def format_output(vulnerabilities: List[Vulnerability]) -> List[Dict[str, Any]]:
    """Format vulnerabilities as output JSON.
    
    Groups vulnerabilities by (pattern, source, sink) and assigns unique
    names with incrementing counters (e.g., "SQL Injection_1", "SQL Injection_2").
    
    Args:
        vulnerabilities: List of detected vulnerabilities
        
    Returns:
        JSON-serializable list of vulnerability dictionaries
    """
    # Group by pattern, source, sink
    grouped: Dict[Tuple, List[Tuple[str, List[SanitizerInfo]]]] = {}
    
    for vuln in vulnerabilities:
        key = (vuln.pattern_name, vuln.source, vuln.sink)
        if key not in grouped:
            grouped[key] = []
        for flow in vuln.flows:
            if flow not in grouped[key]:
                grouped[key].append(flow)
    
    # Generate output with unique names
    output = []
    pattern_counters: Dict[str, int] = {}
    
    for (pattern_name, source, sink), flows in grouped.items():
        if pattern_name not in pattern_counters:
            pattern_counters[pattern_name] = 0
        pattern_counters[pattern_name] += 1
        
        vuln_name = f"{pattern_name}_{pattern_counters[pattern_name]}"
        
        formatted_flows = []
        for flow_type, sanitizers in flows:
            formatted_sanitizers = [[s[0], s[1]] for s in sanitizers]
            formatted_flows.append([flow_type, formatted_sanitizers])
        
        output.append({
            "vulnerability": vuln_name,
            "source": [source[0], source[1]],
            "sink": [sink[0], sink[1]],
            "flows": formatted_flows
        })
    
    return output


def write_output(output: List[Dict[str, Any]], output_path: str) -> None:
    """Write formatted output to a JSON file.
    
    Args:
        output: JSON-serializable output data
        output_path: Path to write the output file
    """
    with open(output_path, 'w') as f:
        json.dump(output, f, indent=4)

