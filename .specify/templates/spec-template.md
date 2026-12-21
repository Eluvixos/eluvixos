# Feature [NNN]: [Feature Title]

## Overview

[Concise summary of the problem, user need, and target boundary — aim for 150-1500 words per feature spec.]

## User Stories

- As a [role], I want [capability] so that [measurable outcome].

## Functional Requirements

- **FR-001**: [Observable behavior with concrete inputs, outputs, and error handling.]
- **FR-002**: [Boundary and validation invariant.]

## Worked Input/Output Examples

### Example 1: Happy Path Invocation
**Input / Command:**
```bash
# Exact command, HTTP request, or function call
```
**Expected Output:**
```text
# Exact expected stdout, JSON response, or return value
```
Exit code: `0`.

### Example 2: Error / Rejection Path
**Input / Command:**
```bash
# Invalid input or boundary violation
```
**Expected Output:**
Exit code: `1` (or HTTP 4xx) with explicit diagnostic message.

## Edge & Error Cases

- [Empty/missing inputs, malformed syntax, permission errors, and failure modes.]

## Anti-Erosion & Module Boundaries

- Keep helper functions focused (`<= 80` lines) and avoid duplicating validation/serialization logic.
- [Specify which modules own domain logic vs CLI/HTTP/storage adapters.]
