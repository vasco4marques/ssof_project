# 1-basic-flow: Vulnerability Explanation

This directory contains examples demonstrating basic taint flow through variable assignments.

---

## 1a-basic-flow

### Source Code
```python
a = ""
b = c()
d(a)
e(b)
```

### Pattern
- **Vulnerability**: A
- **Sources**: `c` (function call)
- **Sinks**: `d`, `e` (function calls)
- **Sanitizers**: None

### Analysis

| Line | Statement | Taint State |
|------|-----------|-------------|
| 1 | `a = ""` | `a` is clean (string literal) |
| 2 | `b = c()` | `b` is tainted by source `c` at line 2 |
| 3 | `d(a)` | `d` is a sink, but `a` is clean → No vulnerability |
| 4 | `e(b)` | `e` is a sink, `b` is tainted → **Vulnerability detected** |

### Output: 1 Vulnerability

**A_1**: Source `c` (line 2) → Sink `e` (line 4)
- The tainted value from `c()` is stored in `b`
- `b` flows directly to sink `e()` without sanitization

---

## 1b-basic-flow

### Source Code
```python
a = ""
a = b()
c = a
d = c
e(d)
c = ""
```

### Pattern
- **Vulnerability**: A
- **Sources**: `b`, `c` (function calls and variable reads)
- **Sinks**: `d`, `e` (variable assignment and function call)
- **Sanitizers**: None

### Analysis

| Line | Statement | Taint State |
|------|-----------|-------------|
| 1 | `a = ""` | `a` is clean |
| 2 | `a = b()` | `a` is now tainted by source `b` at line 2 |
| 3 | `c = a` | `c` is tainted (from `a`); also `c` is a source when read |
| 4 | `d = c` | `d` is a **sink**; `c` is tainted → Vulnerability. Also reading `c` creates new source |
| 5 | `e(d)` | `e` is a **sink**; `d` is tainted → Vulnerability |
| 6 | `c = ""` | `c` is now clean (but this doesn't affect previous flows) |

### Key Insight: Variable as Source
When `c` is listed as a source in the pattern, reading variable `c` on line 4 creates a new source entry `("c", 4)`.

### Output: 4 Vulnerabilities

1. **A_1**: Source `b` (line 2) → Sink `d` (line 4)
   - Flow: `b()` → `a` → `c` → assignment to `d`

2. **A_2**: Source `c` (line 4) → Sink `d` (line 4)
   - Flow: Reading `c` on line 4 is itself a source → assignment to `d`

3. **A_3**: Source `b` (line 2) → Sink `e` (line 5)
   - Flow: `b()` → `a` → `c` → `d` → `e()`

4. **A_4**: Source `c` (line 4) → Sink `e` (line 5)
   - Flow: Reading `c` on line 4 → `d` → `e()`

---

## Key Concepts Demonstrated

1. **Taint Propagation**: Taint flows through assignments (`a = b` means `a` gets `b`'s taint)
2. **Order Matters**: Line 6 (`c = ""`) doesn't undo previous vulnerabilities
3. **Variables as Sources**: If a variable name is in the sources list, reading it creates a source
4. **Variables as Sinks**: If a variable name is in the sinks list, assigning to it is a sink

