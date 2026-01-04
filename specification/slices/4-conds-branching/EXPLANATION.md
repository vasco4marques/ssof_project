# 4-conds-branching: Vulnerability Explanation

This directory demonstrates taint analysis with conditional branching (if/else statements).

---

## 4a-conds-branching

### Source Code
```python
if c > 0:
    a = b()
    if c < 3:
        a = f(a)
    else:
        c = d(a)
e(a, c)
```

### Patterns

**Pattern A:** Sources: `f`, Sinks: `e`
**Pattern B:** Sources: `d`, Sinks: `c`, `e`

### Control Flow Paths

```
                    ┌─────────────────┐
                    │   if c > 0:     │
                    └────────┬────────┘
           ┌─────────────────┼─────────────────┐
           │ TRUE            │                 │ FALSE
           ▼                 │                 ▼
    ┌──────────────┐         │          (skip block)
    │  a = b()     │         │                 │
    └──────┬───────┘         │                 │
           │                 │                 │
    ┌──────┴───────┐         │                 │
    │  if c < 3:   │         │                 │
    └──────┬───────┘         │                 │
     TRUE  │  FALSE          │                 │
      │    │                 │                 │
      ▼    ▼                 │                 │
  a=f(a)  c=d(a)             │                 │
      │    │                 │                 │
      └────┴─────────────────┴─────────────────┘
                             │
                             ▼
                      e(a, c)
```

### Analysis

**Key insight**: Variables may or may not be assigned depending on path taken.

| Path | Assignments | State at line 7 |
|------|-------------|-----------------|
| `c <= 0` | None | `a`, `c` are uninstantiated (implicit sources) |
| `c > 0` and `c < 3` | `a = b()`, `a = f(a)` | `a` tainted by `f` |
| `c > 0` and `c >= 3` | `a = b()`, `c = d(a)` | `c` tainted by `d` |

### Output: 7 Vulnerabilities

**Pattern B:**
1. **B_1**: `d` (line 6) → `c` (line 6) - assignment to sink `c`
2. **B_2**: `a` (line 7) → `e` (line 7) - `a` is implicit source (path where outer if is false)
3. **B_3**: `d` (line 6) → `e` (line 7) - `c` carries taint from `d` to `e`
4. **B_4**: `c` (line 7) → `e` (line 7) - `c` is implicit source (read at line 7)

**Pattern A:**
5. **A_1**: `f` (line 4) → `e` (line 7) - `a` carries taint from source `f`
6. **A_2**: `a` (line 7) → `e` (line 7) - `a` is implicit source
7. **A_3**: `c` (line 7) → `e` (line 7) - `c` is implicit source

---

## 4b-conds-branching

### Source Code
```python
a = b()
if g == 0:
    a = ""
    d = t()
else:
    a = c(a, d)
e(a, d)
```

### Patterns

**Pattern A:** Sources: `b`, Sanitizers: `t`, Sinks: `e`
**Pattern B:** Sources: `t`, Sinks: `a`
**Pattern C:** Sources: `a`, Sanitizers: `c`, Sinks: `e`

### Control Flow Analysis

| Path | Line 1 | if-branch | State at line 7 |
|------|--------|-----------|-----------------|
| `g == 0` | `a = b()` | `a = ""`, `d = t()` | `a` clean, `d` tainted by `t` |
| `g != 0` | `a = b()` | `a = c(a, d)` | `a` tainted (sanitized by `c`), `d` implicit |

### Branch Merging

After merging both branches:
- `a` may contain: `""` OR `c(b(), d)` - merged taint
- `d` may contain: `t()` OR be uninstantiated - merged

### Output: 8 Vulnerabilities

**Pattern B:**
1. **B_1**: `d` (line 6) → `a` (line 6) - `d` (implicit) flows to sink `a`

**Pattern A:**
2. **A_1**: `b` (line 1) → `e` (line 7) - `b` taint reaches `e` through else-branch path
3. **A_2**: `d` (line 6) → `e` (line 7) - `d` (implicit) flows to `e`
4. **A_3**: `d` (line 7) → `e` (line 7) - reading `d` as argument

**Pattern C:**
5. **C_1**: `a` (line 6) → `e` (line 7) - reading `a` in `c(a, d)`, sanitized by `c`
6. **C_2**: `d` (line 6) → `e` (line 7) - `d` passes through sanitizer `c`
7. **C_3**: `a` (line 7) → `e` (line 7) - reading `a` at line 7 (unsanitized path exists)
8. **C_4**: `d` (line 7) → `e` (line 7) - reading `d` at line 7

---

## Key Concepts Demonstrated

1. **Branch Merging**: After if/else, variable state is union of both branches
2. **Conditional Assignment**: Variable only "defined" if assigned in ALL branches
3. **Implicit Sources from Branches**: If a variable is only assigned in one branch, it's still potentially uninstantiated
4. **Nested Conditionals**: Sources/sinks can appear at any nesting level
5. **Path-Sensitive Analysis**: Different paths can lead to different vulnerability patterns

