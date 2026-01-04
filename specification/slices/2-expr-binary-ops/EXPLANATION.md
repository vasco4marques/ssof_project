# 2-expr-binary-ops: Vulnerability Explanation

This directory demonstrates taint propagation through binary operations and how sanitized and unsanitized data can reach sinks simultaneously.

---

## 2-expr-binary-ops

### Source Code
```python
a = b()
c = s("ola", a)
f = e(c + "oi" + d + "hi", a)
```

### Patterns

**Pattern A:**
- **Sources**: `a` (variable read)
- **Sinks**: `d`, `e`
- **Sanitizers**: None

**Pattern B:**
- **Sources**: `b` (function call)
- **Sinks**: `a`, `e`
- **Sanitizers**: `s`

---

### Analysis

#### Line 1: `a = b()`
- `b()` is a source for Pattern B
- Result stored in `a`
- `a` is also a **sink** for Pattern B → **B_1 vulnerability**

#### Line 2: `c = s("ola", a)`
- `s` is a sanitizer for Pattern B
- `a` is read here (source for Pattern A at line 2)
- For Pattern B: The taint from `b()` passes through sanitizer `s`
- `c` now contains: sanitized taint from `b` (via `s`)

#### Line 3: `f = e(c + "oi" + d + "hi", a)`
- `e` is a sink for both patterns
- First argument: `c + "oi" + d + "hi"
  - `c` carries sanitized taint from `b`
  - `d` is an **uninstantiated variable** (implicit source)
- Second argument: `a`
  - Carries unsanitized taint from `b`
  - Also, reading `a` here creates source `("a", 3)` for Pattern A

---

### Taint Flow Diagram

```
Line 1:  b() ─────────────────────────────────────────┐
              │                                       │
              ▼                                       │
         a = b()  ◄── sink for B (B_1)                │
              │                                       │
Line 2:       │                                       │
              ▼                                       │
         s("ola", a) ──► sanitized by s               │
              │                    │                  │
              ▼                    │                  │
         c = sanitized(b)          │                  │
                                   │                  │
Line 3:       │                    │                  │
              ▼                    ▼                   ▼
         e(c + ... + d, a) ◄── sink receives:
                              - c (sanitized b)
                              - d (implicit source)
                              - a (unsanitized b, also source "a")
```

---

### Output: 6 Vulnerabilities

#### Pattern B Vulnerabilities:

1. **B_1**: Source `b` (line 1) → Sink `a` (line 1)
   - `a = b()` assigns tainted data to sink variable `a`
   - Flow: explicit, unsanitized

2. **B_2**: Source `b` (line 1) → Sink `e` (line 3)
   - Two flows reach the sink:
     - **Flow 1**: Through `c` (sanitized by `s` at line 2)
     - **Flow 2**: Through second argument `a` (unsanitized)

3. **B_3**: Source `d` (line 3) → Sink `e` (line 3)
   - `d` is an uninstantiated variable (implicit source)
   - Flows directly into `e()` via binary operation

#### Pattern A Vulnerabilities:

4. **A_1**: Source `a` (line 2) → Sink `e` (line 3)
   - Reading `a` on line 2 (in `s("ola", a)`) creates a source
   - This flows through `c` to sink `e`

5. **A_2**: Source `d` (line 3) → Sink `e` (line 3)
   - `d` is an implicit source (uninstantiated)
   - Flows directly to sink `e`

6. **A_3**: Source `a` (line 3) → Sink `e` (line 3)
   - Reading `a` as second argument to `e()` is a source
   - Flows directly to sink `e`

---

## Key Concepts Demonstrated

1. **Binary Operation Taint**: `c + "oi" + d` combines taints from all tainted operands
2. **Multiple Flows to Same Sink**: B_2 has two flows - one sanitized, one unsanitized
3. **Sanitizer Application**: `s` sanitizes for Pattern B but not Pattern A
4. **Implicit Sources**: `d` is never assigned, so it's an implicit source
5. **Same Variable, Different Lines**: `a` read on line 2 vs line 3 creates different source entries

