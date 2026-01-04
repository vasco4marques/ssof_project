# 6-sanitization: Vulnerability Explanation

This directory demonstrates how sanitization works and when it applies (or doesn't apply) to taint flows.

---

## 6a-sanitization

### Source Code
```python
a = b("ola")
c(a)
d = e(a) + a
z(f, a)
```

### Patterns

**Pattern A:** Sources: `b`, Sanitizers: `c`, `e`, Sinks: `z`
**Pattern B:** Sources: `b`, Sanitizers: `c`, `e`, Sinks: `d`

### Analysis

#### Line 1: `a = b("ola")`
- `a` is tainted by source `b`

#### Line 2: `c(a)`
- `c` is a sanitizer, but its result is NOT stored
- **`a` remains unsanitized** - sanitization only applies to the return value
- This is a "dead" sanitization - it doesn't intercept the flow

#### Line 3: `d = e(a) + a`
- `e(a)` - sanitizer applied, result is sanitized
- `+ a` - raw `a` is still tainted (unsanitized)
- `d` receives BOTH: sanitized taint (from `e`) AND unsanitized taint (from `a`)
- `d` is a sink for Pattern B → **vulnerability detected**

#### Line 4: `z(f, a)`
- `z` is a sink for Pattern A
- `f` is an implicit source (never assigned)
- `a` is still unsanitized (line 2's `c(a)` didn't help)
- **Vulnerability detected**

### Key Insight: Sanitization Must Intercept the Flow

```
WRONG (doesn't sanitize):          RIGHT (sanitizes):
    a = tainted                        a = tainted
    sanitize(a)  ← result discarded    a = sanitize(a)  ← result saved
    sink(a)      ← still tainted       sink(a)          ← now clean
```

### Output: 3 Vulnerabilities

1. **B_1**: `b` (line 1) → `d` (line 3)
   - Two flows reach sink `d`:
     - Via `e(a)` → sanitized by `e`
     - Via direct `+ a` → unsanitized

2. **A_1**: `f` (line 4) → `z` (line 4)
   - `f` is implicit source, flows directly to `z`

3. **A_2**: `b` (line 1) → `z` (line 4)
   - `a` carries `b` taint to `z`
   - `c(a)` on line 2 did NOT sanitize because result was discarded

---

## 6b-sanitization

### Source Code
```python
a = b()
c = d("booboo", a, e)
e = f(a)
```

### Patterns

**Pattern A:** Sources: `b`, Sanitizers: `d`, Sinks: `e`
**Pattern B:** Sources: `b`, Sanitizers: `f`, Sinks: `c`

### Analysis

#### Line 1: `a = b()`
- `a` is tainted by source `b`

#### Line 2: `c = d("booboo", a, e)`
- `d` is a sanitizer for Pattern A (but `c` is the sink for Pattern B!)
- `c` is a sink for Pattern B
- Arguments include:
  - `a` - tainted by `b`
  - `e` - implicit source (not yet assigned)
- **Pattern B vulnerability**: `b` → `c` (unsanitized, `f` hasn't been called yet)
- **Pattern B vulnerability**: `e` → `c` (implicit source)

#### Line 3: `e = f(a)`
- `e` is a sink for Pattern A
- `f` is a sanitizer for Pattern B (but sink `c` already reached!)
- `a` flows to `e`
- **Pattern A vulnerability**: `b` → `e` (unsanitized for Pattern A)

### Key Insight: Order Matters

```
Timeline:
    Line 1: b() creates taint
    Line 2: Taint reaches sink c (Pattern B) - f hasn't sanitized yet!
    Line 3: Taint reaches sink e (Pattern A) - d was called but didn't intercept this path
```

For Pattern B:
- Sanitizer `f` is on line 3, AFTER sink `c` on line 2
- Sanitizer cannot retroactively sanitize

For Pattern A:
- Sanitizer `d` is on line 2, but it sanitizes `d`'s return value
- The flow to `e` on line 3 uses `a` directly, not `d`'s result

### Output: 3 Vulnerabilities

1. **B_1**: `b` (line 1) → `c` (line 2)
   - `a` flows to `c` before `f` can sanitize

2. **B_2**: `e` (line 2) → `c` (line 2)
   - Reading `e` before it's assigned (implicit source)

3. **A_1**: `b` (line 1) → `e` (line 3)
   - `a` flows to `e`
   - `d` on line 2 doesn't intercept this flow (different path)

---

## Sanitization Rules Summary

### When Sanitization Applies:
1. **Return value must be used**: `x = sanitize(tainted)` - `x` is sanitized
2. **Must be on the flow path**: Sanitizer must be between source and sink
3. **Must happen before sink**: Temporal order matters

### When Sanitization Does NOT Apply:
1. **Result discarded**: `sanitize(tainted)` alone doesn't help
2. **Different path**: Sanitizing one copy doesn't affect other paths
3. **After sink reached**: Can't retroactively sanitize

### Visualization

```
Source: b()
    │
    ├──────────────────┬────────────────────┐
    │                  │                    │
    ▼                  ▼                    ▼
sanitize(a)        x = sanitize(a)      sink(a)
    │                  │                    │
    ▼                  ▼                    ▼
  (discarded)     x is clean           VULNERABILITY
    │                  │                (unsanitized)
    ▼                  ▼
sink(a)            sink(x)
    │                  │
    ▼                  ▼
VULNERABILITY      No vulnerability
(still tainted)    (x was sanitized)
```

