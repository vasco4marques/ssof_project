# 5-loops: Vulnerability Explanation

This directory demonstrates taint analysis with while loops, including loop unfolding for detecting vulnerabilities across iterations.

---

## 5a-loops-unfolding

### Source Code
```python
a = b("username")
while e == "":
    c = d(a)
    e = f(c)
    a = e
g = h(a)
```

### Patterns

**Pattern A:** Sources: `b`, Sanitizers: `d`, Sinks: `h`
**Pattern B:** Sources: `f`, Sinks: `c`

### Loop Unfolding Analysis

The analyzer "unfolds" the loop to consider multiple iterations:

**Iteration 0 (before loop):**
- `a` = tainted by `b`

**Iteration 1:**
- `c = d(a)` → `c` = sanitized(b)
- `e = f(c)` → `e` tainted by source `f`
- `a = e` → `a` now tainted by `f`

**Iteration 2:**
- `c = d(a)` → sink `c` receives taint from `f` (from previous iteration)
- `a` cycles through sanitizer `d`

**After loop:**
- `a` may contain: original `b` taint OR sanitized version through `d`

### Output: 2 Vulnerabilities

1. **B_1**: `f` (line 4) → `c` (line 3)
   - In iteration 2+, `a` contains `f` taint (from `a = e`)
   - This flows to sink `c` via `d(a)`

2. **A_1**: `b` (line 1) → `h` (line 6)
   - Two flows:
     - **Unsanitized**: If loop runs 0 times, `a` still has raw `b` taint
     - **Sanitized by `d`**: If loop runs 1+ times, `b` passes through `d`

---

## 5b-loops-unfolding

### Source Code
```python
a = b("username")
c = ""
d = ""
while e == "":
    c = d
    if x == 42:
        d = a
    a = s(a + 1)
q = z(c)
```

### Patterns

**Pattern A:** Sources: `b`, Sanitizers: `s`, Sinks: `q`
**Pattern B:** Sources: `b`, Sinks: `c`

### Loop Unfolding with Conditional

**Iteration 1:**
- `c = d` → `c` gets `""` (clean)
- if `x == 42`: `d = a` → `d` gets `b` taint
- `a = s(a + 1)` → `a` gets sanitized

**Iteration 2:**
- `c = d` → `c` gets `b` taint (if condition was true in iter 1)
- `a = s(a + 1)` → `a` stays sanitized

**Key insight**: `b` taint can reach `c` through the path:
`b → a → d (via if) → c (next iteration)`

### Output: 2 Vulnerabilities

1. **B_1**: `b` (line 1) → `c` (line 5)
   - Taint flows: `b → a → d → c`
   - Requires 2+ loop iterations with condition true once

2. **A_1**: `b` (line 1) → `q` (line 9)
   - Two flows:
     - **Unsanitized**: Through `c` path (b → a → d → c → z → q)
     - **Sanitized**: Through `s` if loop runs

---

## 5c-loops-unfolding

### Source Code
```python
a = b("ola")
while True:
    if x == a:
        c = s(a, 1)
    else:
        x = x + 1
q = z(c)
```

### Patterns

**Pattern A:** Sources: `b`, Sanitizers: `s`, Sinks: `z`
**Pattern B:** Sources: `s`, Sanitizers: `z`, Sinks: `q`

### Analysis

**Key points:**
- `c` is only assigned inside the if-branch
- `c` may be uninstantiated if the if-branch is never taken
- When `c` is assigned, it's sanitized by `s`

### Output: 4 Vulnerabilities

**Pattern A:**
1. **A_1**: `b` (line 1) → `z` (line 7)
   - Flow through `c`: `b → a → s(a) → c → z`
   - Sanitized by `s`

2. **A_2**: `c` (line 7) → `z` (line 7)
   - `c` is an implicit source (may not be assigned)
   - Unsanitized

**Pattern B:**
3. **B_1**: `s` (line 4) → `q` (line 7)
   - `s` is a source, flows through `c` → `z` (sanitizer) → `q`
   - Sanitized by `z`

4. **B_2**: `c` (line 7) → `q` (line 7)
   - `c` as implicit source → `z` (sanitizer) → `q`
   - Sanitized by `z`

---

## Loop Unfolding Strategy

The analyzer handles loops by:

1. **Multiple iterations**: Running the loop body multiple times (typically 2-3)
2. **State merging**: After each iteration, merging the new state with the previous
3. **Fixpoint detection**: Stopping when no new taint information is discovered
4. **Sanitizer deduplication**: Same sanitizer applied multiple times counts as one

```
Initial State → Iteration 1 → Merge → Iteration 2 → Merge → ... → Final State
```

---

## Key Concepts Demonstrated

1. **Cross-Iteration Taint**: Taint from iteration N can affect iteration N+1
2. **Loop-Dependent Vulnerabilities**: Some vulnerabilities only manifest after multiple iterations
3. **Sanitizer in Loop**: May or may not apply depending on iteration count
4. **Zero-Iteration Path**: Loop may not execute at all, preserving pre-loop taint
5. **Conditional in Loop**: Creates multiple paths within each iteration

