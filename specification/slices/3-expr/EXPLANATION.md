# 3-expr: Vulnerability Explanation

This directory demonstrates taint propagation through complex expressions including nested function calls, attributes, and subscripts.

---

## 3a-expr-func-calls

### Source Code
```python
a = b("ola")
c = d("oi", e(f(a)), a)
e(c)
```

### Patterns

**Pattern A:**
- **Sources**: `b`
- **Sanitizers**: `f`
- **Sinks**: `c`, `e`

**Pattern B:**
- **Sources**: `b`
- **Sanitizers**: `e`, `d`
- **Sinks**: `c`

### Analysis

#### Line 1: `a = b("ola")`
- `b()` is a source → `a` is tainted by `("b", 1)`

#### Line 2: `c = d("oi", e(f(a)), a)`
Nested evaluation (inside-out):
1. `f(a)` - sanitizes `a` for Pattern A
2. `e(f(a))` - sink for Pattern A (receives sanitized data); sanitizer for Pattern B
3. `d("oi", ..., a)` - sanitizer for Pattern B; assignment to `c` is a sink

**Two paths for taint from `b`:**
- Path 1: `b` → `a` → `f(a)` [sanitized] → `e()` → `d()` → `c`
- Path 2: `b` → `a` → directly to `d()` → `c` (unsanitized)

#### Line 3: `e(c)`
- `e` is a sink for Pattern A
- `c` contains taint from both paths

### Output: 4 Vulnerabilities

1. **A_1**: `b` (line 1) → `e` (line 2) - sanitized by `f`
2. **A_2**: `b` (line 1) → `c` (line 2) - two flows (sanitized + unsanitized)
3. **A_3**: `b` (line 1) → `e` (line 3) - two flows (sanitized + unsanitized)
4. **B_1**: `b` (line 1) → `c` (line 2) - two flows with different sanitizer chains

---

## 3b-expr-func-calls

### Source Code
```python
z(t(a("username")))
```

### Patterns

**Pattern A:** Sources: `a`, Sanitizers: `t`, Sinks: `z`
**Pattern B:** Sources: `a`, Sanitizers: `z`, Sinks: `t`

### Analysis

Evaluation order (inside-out):
1. `a("username")` - source for both patterns
2. `t(...)` - sanitizer for A; sink for B
3. `z(...)` - sink for A; sanitizer for B (but sink already reached)

### Output: 2 Vulnerabilities

1. **B_1**: `a` (line 1) → `t` (line 1) - unsanitized (reaches sink before `z`)
2. **A_1**: `a` (line 1) → `z` (line 1) - sanitized by `t`

---

## 3c-expr-attributes

### Source Code
```python
c.e = 0
a.f = b.m() + c.e
```

### Patterns

**Pattern A:** Sources: `m`, Sinks: `a`
**Pattern B:** Sources: `b`, Sinks: `f`

### Analysis

#### Line 1: `c.e = 0`
- `c` is never directly assigned → implicit source
- Assigning to `c.e` doesn't "define" `c`

#### Line 2: `a.f = b.m() + c.e`
- `b.m()` - method call; `m` is a source for A; `b` is implicit source
- `c.e` - accessing attribute of implicit source `c`
- `a.f` - assigning to attribute `f` (sink for B) of object `a` (sink for A)

### Output: 5 Vulnerabilities

**Pattern B (sink: `f`):**
1. **B_1**: `b` (line 2) → `f` (line 2) - `b` is implicit source
2. **B_2**: `c` (line 2) → `f` (line 2) - `c` is implicit source

**Pattern A (sink: `a`):**
3. **A_1**: `m` (line 2) → `a` (line 2) - method `m` is explicit source
4. **A_2**: `b` (line 2) → `a` (line 2) - `b` is implicit source
5. **A_3**: `c` (line 2) → `a` (line 2) - `c` is implicit source

---

## 3d-expr-subscript

### Source Code
```python
a = b[0]
c = s[a]

c[0] = 0
c[e+f] = 0
d = len(c)
```

### Patterns

**Pattern A:** Sources: `a`, Sinks: `c`
**Pattern B:** Sources: `b`, Sanitizers: `s`, Sinks: `d`

### Analysis

| Line | Statement | Taint Effects |
|------|-----------|---------------|
| 1 | `a = b[0]` | `a` tainted by implicit source `b` |
| 2 | `c = s[a]` | `c` = sink; tainted by `s`, `b` (via `a`), and `a` itself |
| 4 | `c[0] = 0` | `c` is sink; receives its own accumulated taint |
| 5 | `c[e+f] = 0` | `c` is sink; also receives taint from `e` and `f` (implicit sources) |
| 6 | `d = len(c)` | `d` = sink for B; receives all of `c`'s taint |

### Key Insight: Index Taint Leaks to Container
When assigning to `c[e+f]`, the taint from the index expression (`e+f`) flows into container `c`.

### Output: 15 Vulnerabilities

**Pattern A (11 vulnerabilities to sink `c`):**
- A_1 to A_3: Sources `s`, `b`, `a` → `c` at line 2
- A_4 to A_6: Same sources → `c` at line 4
- A_7 to A_11: Same sources + `e`, `f` → `c` at line 5

**Pattern B (4 vulnerabilities to sink `d`):**
- B_1: `s` → `d` (implicit source)
- B_2: `b` → `d` (propagated through `a` and `c`)
- B_3: `e` → `d` (from index on line 5)
- B_4: `f` → `d` (from index on line 5)

---

## Key Concepts Demonstrated

1. **Nested Function Calls**: Evaluate inside-out; each can be source/sink/sanitizer
2. **Multiple Flow Paths**: Same source can reach sink via different paths
3. **Attribute Access**: Both object and method/attribute can be sources
4. **Implicit Sources**: Uninstantiated variables are sources for all patterns
5. **Subscript Taint**: Both container and index contribute taint
6. **Index-to-Container Leak**: Taint from subscript index flows to container

