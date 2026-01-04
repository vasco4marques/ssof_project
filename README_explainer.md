# Python Static Taint Analyzer — Explainer Document

A comprehensive guide to understanding the Python Static Taint Analyzer.

---

## Table of Contents

1. [Overview](#1-overview)
2. [Quick Start](#2-quick-start)
3. [High-Level Architecture](#3-high-level-architecture)
4. [Module Breakdown](#4-module-breakdown)
5. [Important Behaviors and Invariants](#5-important-behaviors-and-invariants)
6. [Configuration and Dependencies](#6-configuration-and-dependencies)
7. [Observability](#7-observability)
8. [Testing Guidance](#8-testing-guidance)
9. [Potential Issues and Improvements](#9-potential-issues-and-improvements)
10. [Glossary](#10-glossary)

---

## 1. Overview

### What This Tool Does

The Python Static Taint Analyzer is a **static analysis tool** for detecting security vulnerabilities in Python code. It analyzes "program slices" (isolated sequences of Python statements) to find dangerous data flows from untrusted **sources** to security-sensitive **sinks**.

The tool identifies two types of information flow:

- **Explicit flows**: Direct data propagation through assignments and function calls (e.g., `x = tainted_input`)
- **Implicit flows**: Information leakage through control-flow (e.g., `if tainted_input: x = 1`)

### Project Structure

```
project/
├── py_analyser.py      # Main entry point (backward-compatible wrapper)
├── taint_domain.py     # Core data structures (TaintInfo, VariableState, Pattern)
├── analyzer.py         # TaintAnalyzer class with analysis logic
├── io_utils.py         # File I/O and output formatting
├── cli.py              # Command-line interface
├── run_all_tests.sh    # Test runner script
└── output/             # Generated analysis results
```

### How It Fits Into the System

- **A standalone CLI tool** — run from command line with slice and pattern files
- **Part of a security analysis pipeline** — expects pre-processed slices and vulnerability patterns
- **Output-oriented** — writes JSON results to `./output/` directory

---

## 2. Quick Start

### How to Run

```bash
python py_analyser.py <slice.py> <patterns.json>
```

Or directly via the CLI module:

```bash
python cli.py <slice.py> <patterns.json>
```

### Arguments

| Argument | Description |
|----------|-------------|
| `<slice.py>` | Path to a Python file containing the code slice to analyze |
| `<patterns.json>` | Path to a JSON file defining vulnerability patterns |

### Example Commands

```bash
# Analyze a basic flow slice
python py_analyser.py specification/slices/1-basic-flow/1a-basic-flow.py \
                      specification/slices/1-basic-flow/1a-basic-flow.patterns.json

# Run all tests
./run_all_tests.sh --compare
```

### Pattern File Format

```json
[
  {
    "vulnerability": "SQL Injection",
    "sources": ["get", "request"],
    "sanitizers": ["escape", "quote"],
    "sinks": ["execute", "raw"],
    "implicit": "yes"
  }
]
```

### Output Format

```json
[
  {
    "vulnerability": "SQL Injection_1",
    "source": ["get", 1],
    "sink": ["execute", 5],
    "flows": [
      ["explicit", [["escape", 3]]]
    ]
  }
]
```

---

## 3. High-Level Architecture

### Module Dependencies

```
┌─────────────────────────────────────────────────────────────────────┐
│                         py_analyser.py                              │
│                    (backward-compatible wrapper)                    │
│                              │                                      │
│                    imports & re-exports                             │
│                              │                                      │
│         ┌────────────────────┼────────────────────┐                 │
│         │                    │                    │                 │
│         ▼                    ▼                    ▼                 │
│  ┌─────────────┐     ┌─────────────┐     ┌─────────────┐           │
│  │   cli.py    │     │ analyzer.py │     │ io_utils.py │           │
│  │             │     │             │     │             │           │
│  │  • main()   │     │ • Taint-    │     │ • load_     │           │
│  │  • CLI args │     │   Analyzer  │     │   patterns  │           │
│  │  • Run flow │     │ • AST walk  │     │ • format_   │           │
│  └──────┬──────┘     └──────┬──────┘     │   output    │           │
│         │                   │            └──────┬──────┘           │
│         │                   │                   │                  │
│         └───────────────────┴───────────────────┘                  │
│                             │                                      │
│                             ▼                                      │
│                    ┌─────────────────┐                             │
│                    │ taint_domain.py │                             │
│                    │                 │                             │
│                    │ • Pattern       │                             │
│                    │ • TaintInfo     │                             │
│                    │ • VariableState │                             │
│                    │ • Vulnerability │                             │
│                    └─────────────────┘                             │
└─────────────────────────────────────────────────────────────────────┘
```

### Data Flow Sequence

```mermaid
sequenceDiagram
    participant User
    participant CLI as cli.py
    participant IO as io_utils.py
    participant Analyzer as analyzer.py
    participant Domain as taint_domain.py
    participant FS as FileSystem

    User->>CLI: python py_analyser.py slice.py patterns.json
    CLI->>FS: Read slice.py
    CLI->>CLI: ast.parse(source)
    CLI->>IO: load_patterns(patterns.json)
    IO->>FS: Read JSON file
    IO-->>CLI: List[Pattern]
    
    CLI->>Analyzer: TaintAnalyzer(patterns)
    CLI->>Analyzer: analyze(tree)
    
    loop For each statement
        Analyzer->>Domain: Create/update TaintInfo
        Analyzer->>Domain: Update VariableState
        Analyzer->>Domain: Record Vulnerability
    end
    
    Analyzer-->>CLI: List[Vulnerability]
    CLI->>IO: format_output(vulnerabilities)
    IO-->>CLI: JSON dict
    CLI->>IO: write_output(output, path)
    IO->>FS: Write JSON file
```

---

## 4. Module Breakdown

### 4.1 `taint_domain.py` — Core Data Structures

This module defines the abstract domain for taint analysis.

#### Type Aliases

```python
SourceInfo = Tuple[str, int]      # (source_name, line_number)
SanitizerInfo = Tuple[str, int]   # (sanitizer_name, line_number)
FlowEntry = Tuple[bool, List[SanitizerInfo]]  # (is_implicit, sanitizers)
```

#### `Pattern` Dataclass

Represents a vulnerability pattern loaded from JSON.

```python
@dataclass
class Pattern:
    name: str           # e.g., "SQL Injection"
    sources: Set[str]   # Entry points: {"get", "request"}
    sanitizers: Set[str] # Neutralizing functions: {"escape"}
    sinks: Set[str]     # Dangerous endpoints: {"execute"}
    implicit: bool      # Whether to track implicit flows
```

#### `TaintInfo` Dataclass

Tracks taint information for a value, including all sources and sanitizer chains.

```python
flows: Dict[SourceInfo, List[FlowEntry]]
# Example:
# {
#   ("request", 1): [
#     (False, []),                    # explicit, no sanitizers
#     (True, [("escape", 3)])         # implicit, sanitized
#   ]
# }
```

**Key methods**:

| Method | Purpose |
|--------|---------|
| `copy()` | Deep copy for state preservation across branches |
| `add_source(source, is_implicit)` | Register a new taint source |
| `merge_with(other)` | Union of flows (used at control-flow merge points) |
| `apply_sanitizer(sanitizer)` | Add sanitizer to all flow chains |
| `make_implicit()` | Convert all flows to implicit (for condition tainting) |

#### `Vulnerability` Dataclass

Represents a detected vulnerability for output.

```python
@dataclass
class Vulnerability:
    pattern_name: str
    source: SourceInfo
    sink: SourceInfo
    flows: List[Tuple[str, List[SanitizerInfo]]]
```

#### `VariableState` Class

Tracks the taint state of all variables at a program point.

**Two tracking mechanisms**:
1. `state: Dict[str, TaintInfo]` — Current taint for each variable
2. `defined: Set[str]` — Variables that have been definitely assigned

**Key invariant**: In `merge_with()`, a variable is only "defined" if defined in **both** branches.

---

### 4.2 `analyzer.py` — Analysis Engine

Contains the `TaintAnalyzer` class that performs the actual static analysis.

#### Constructor

```python
def __init__(self, patterns: List[Pattern], max_loop_iterations: int = 3):
    self.patterns = patterns
    self.max_loop_iterations = max_loop_iterations
    self.vulnerabilities: List[Vulnerability] = []
    self.var_state = VariableState()
    self.implicit_sources: Set[str] = set()
    self.implicit_context: List[TaintInfo] = []  # Stack for nested conditions
```

#### Core Methods

| Method | Purpose |
|--------|---------|
| `analyze(tree)` | Entry point — analyzes AST and returns vulnerabilities |
| `_analyze_stmt(stmt)` | Dispatch statement analysis by type |
| `_analyze_assign(stmt)` | Handle assignments — primary taint propagation |
| `_analyze_expr(expr)` | Recursively analyze expressions |
| `_analyze_call(call)` | Handle function calls (sources, sinks, sanitizers) |
| `_analyze_if(if_stmt)` | Analyze if statements with implicit flow tracking |
| `_analyze_while(while_stmt)` | Analyze loops with unfolding |
| `_record_sink(pattern, taint, sink)` | Record detected vulnerabilities |

#### Implicit Flow Tracking

The `implicit_context` stack tracks taint from enclosing conditions:

```python
# In _analyze_if:
condition_taint = self._analyze_expr(if_stmt.test)
implicit_taint = condition_taint.make_implicit()
self.implicit_context.append(implicit_taint)
# ... analyze body ...
self.implicit_context.pop()
```

Any assignment inside a conditional block inherits the condition's taint as implicit.

#### Loop Unfolding

Loops are analyzed by unfolding a fixed number of times (default: 3):

```python
for _ in range(self.max_loop_iterations):
    state_before = self.var_state.copy()
    # analyze body
    self.var_state = state_before.merge_with(self.var_state)
```

---

### 4.3 `io_utils.py` — File I/O

Handles reading patterns and writing output.

#### `load_patterns(pattern_file: str) -> List[Pattern]`

Loads vulnerability patterns from a JSON file.

```python
# Defaults to implicit=False if not specified
implicit=p.get('implicit', 'no') == 'yes'
```

#### `format_output(vulnerabilities: List[Vulnerability]) -> List[Dict]`

Converts internal vulnerability objects to JSON-serializable format. Groups by (pattern, source, sink) and assigns unique names.

#### `write_output(output: List[Dict], output_path: str)`

Writes formatted output to a JSON file with indentation.

---

### 4.4 `cli.py` — Command Line Interface

Provides the `main()` entry point.

**Flow**:
1. Parse CLI arguments (exactly 2 required)
2. Read and parse the slice file using `ast.parse()`
3. Load patterns via `load_patterns()`
4. Create `TaintAnalyzer` and run `analyze()`
5. Format output via `format_output()`
6. Write to `./output/<slice_name>.output.json`

---

### 4.5 `py_analyser.py` — Backward-Compatible Wrapper

Re-exports all public APIs from the modules for backward compatibility:

```python
from taint_domain import Pattern, TaintInfo, Vulnerability, VariableState, ...
from analyzer import TaintAnalyzer
from io_utils import load_patterns, format_output, write_output
from cli import main

if __name__ == '__main__':
    main()
```

This ensures existing scripts that import from `py_analyser` continue to work.

---

## 5. Important Behaviors and Invariants

### Assumptions the Code Relies On

1. **Well-formed input**: The slice is valid Python parseable by `ast.parse()`
2. **Pattern file structure**: JSON array with specific keys
3. **Single-file slices**: No imports or multi-file analysis
4. **Flat function calls**: No method resolution or call graph analysis

### Critical Invariants

| Invariant | Why It Matters |
|-----------|----------------|
| `defined` intersection on merge | Ensures undefined variables stay undefined if only conditionally assigned |
| Implicit context is a stack | Supports nested if/while correctly |
| Sanitizer deduplication | Prevents infinite growth in loops |
| Flow entries include `is_implicit` | Allows filtering based on pattern settings |

### Soundness vs. Completeness Trade-offs

| Aspect | Design Choice | Trade-off |
|--------|---------------|-----------|
| Loop unfolding | Fixed 3 iterations | May miss vulnerabilities in loops > 3 iterations |
| Branch merging | Union of taints | Sound but may over-report |
| Implicit flow tracking | Optional per-pattern | Flexibility but requires correct pattern configuration |

---

## 6. Configuration and Dependencies

### External Libraries

| Library | Purpose | Standard Library? |
|---------|---------|-------------------|
| `ast` | Parse Python source into AST | Yes |
| `json` | Read patterns, write output | Yes |
| `os` | Create output directory | Yes |
| `sys` | CLI argument parsing, exit | Yes |
| `dataclasses` | Clean data structures | Yes |
| `typing` | Type hints | Yes |

**No external dependencies** — runs with Python 3.11-3.12 standard library only.

### Configuration Values

| Value | Location | Default | Purpose |
|-------|----------|---------|---------|
| `max_loop_iterations` | `analyzer.py` | `3` | Loop unfolding depth |
| Output directory | `cli.py` | `./output/` | Where results are written |

### Environment Variables

None used.

---

## 7. Observability

### Logging Strategy

**None implemented.** The tool is silent during execution — it only produces the output JSON file.

### Metrics/Tracing

**None implemented.**

### Recommendations for Production

If this were production code, consider adding logging:

```python
import logging
logger = logging.getLogger(__name__)

# In analyzer.py analyze():
logger.info(f"Analyzing {len(tree.body)} statements with {len(self.patterns)} patterns")

# In _record_sink():
logger.debug(f"Vulnerability found: {source} -> {sink}")
```

---

## 8. Testing Guidance

### Running Tests

```bash
# Run all slices and compare with expected output
./run_all_tests.sh --compare
```

### What to Test

#### Unit Tests (per module)

| Module | Test Cases |
|--------|------------|
| `taint_domain.py` | `TaintInfo.merge_with()`, `apply_sanitizer()`, `make_implicit()` |
| `taint_domain.py` | `VariableState.merge_with()` — defined intersection logic |
| `analyzer.py` | Each expression type in `_analyze_expr()` |
| `io_utils.py` | Pattern loading with missing/optional fields |

#### Integration Tests

| Scenario | What to Verify |
|----------|----------------|
| Basic explicit flow | Source → Sink detected |
| Sanitized flow | Sanitizer appears in output |
| Implicit flow (if) | Condition taint propagates to body |
| Implicit flow (while) | Loop unfolding captures flows |
| Nested conditions | Implicit context stacking works |
| Pattern filtering | Implicit=no patterns ignore implicit flows |

### Tricky Parts to Test

1. **Loop unfolding edge cases**:
   ```python
   while x:
       y = sanitize(y)  # Sanitizer should appear once, not 3 times
   ```

2. **Conditional definition**:
   ```python
   if cond:
       x = safe()
   sink(x)  # x is NOT defined (might not have been assigned)
   ```

3. **Multiple patterns with different implicit settings**

---

## 9. Potential Issues and Improvements

### Bugs / Footguns

1. **No error handling for malformed JSON patterns** in `io_utils.py`
   - Will crash with `KeyError` if `'vulnerability'` is missing

2. **Silent failure on unsupported AST nodes** in `analyzer.py`
   - Unknown statements are silently ignored

3. **Output file collision**
   - Running on two slices with the same basename will overwrite

### Performance Concerns

1. **Deep copy everywhere**: `TaintInfo.copy()` and `VariableState.copy()` create full deep copies
2. **No memoization**: Re-analyzing the same expressions in loops
3. **O(n) duplicate checking** in `merge_with()`

### Security Concerns

None significant — reads files and writes JSON only.

### Future Improvements

1. **Configurable loop unfolding** via CLI flag:
   ```bash
   python py_analyser.py slice.py patterns.json --max-iterations 5
   ```

2. **Add logging** for debugging and observability

3. **Better output ordering** — sort by source/sink line numbers for deterministic output

4. **Support more AST nodes** — e.g., `For`, `With`, `Try/Except`

5. **Abstract interpreter pattern** — formalize the lattice operations for extensibility

---

## 10. Glossary

| Term | Definition |
|------|------------|
| **Taint** | A marker indicating that data originates from an untrusted source |
| **Source** | An entry point for untrusted data (e.g., `request.GET`) |
| **Sink** | A security-sensitive function that should not receive tainted data (e.g., `execute()`) |
| **Sanitizer** | A function that neutralizes tainted data (e.g., `escape()`) |
| **Explicit flow** | Direct data propagation through assignments and expressions |
| **Implicit flow** | Information leakage through control-flow decisions |
| **Program slice** | A subset of program statements relevant to a particular data flow |
| **Flow-sensitive** | Analysis that considers the order of statements |
| **Pattern** | A vulnerability specification (sources, sinks, sanitizers) |
| **Loop unfolding** | Analyzing a loop by "unrolling" it a fixed number of times |
| **Implicit context** | The accumulated taint from enclosing conditional statements |

---

*Document generated for the Python Static Taint Analyzer — Modular Architecture*
