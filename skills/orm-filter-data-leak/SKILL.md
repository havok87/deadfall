---
name: orm-filter-data-leak
description: Test ORM search and filter endpoints for data leakage through hidden fields, relationship traversal, and predicate oracles. Use when callers control ORM field names or operators.
---

# ORM Filter Data Leak

## Execution boundary

Use the agent's provided execution interfaces to implement this method in standard-library code, or use exposed browser, HTTP/DNS, socket, and file operations. Do not discover, install, or invoke host utilities or external security tools, including via subprocesses; do not call provider SDKs or capability-specific helper APIs. Target API requests and source/payload snippets describe the application being assessed. A missing named tool is not a blocker: implement its relevant logic directly. Only if an essential operation cannot be implemented with the available interfaces, identify that operation and explain what remains unverified.

## Pattern

Look for caller-controlled field names/operators, double underscores, dotted paths, nested filter objects, or errors exposing model names. A field excluded from serialization may remain available to a database predicate.

## Probe relationships and predicates

Use controlled records with distinct synthetic values. Compare a known matching predicate with a known nonmatching predicate, keeping pagination, sorting, authentication, and other filters constant.

```http
GET /api/users?email__contains=a HTTP/1.1
Host: target.example
```

Candidate parameter paths, adapted to the observed ORM:

```text
profile__ssn__startswith=1
created_by__password__contains=a
q[password_digest][startswith]=abc
model__related_model__field__operator=value
field[operator]=value
field.operator=value
```

Operators may include `__contains`, `__startswith`, `__gt`, `__lt`, `__exact`, and `__icontains`; unsupported names are negative evidence, not a reason to assume equivalent behavior across ORMs.

## Confirm a data oracle

A hidden-field predicate that reliably changes result membership/count can leak a value even when the response omits that field. Use a bounded prefix test against a known synthetic secret to demonstrate character recovery. Establish case sensitivity, collation, escaping, empty-value handling, and whether the operator searches a prefix or any substring before interpreting results.

Measure timing only with repeated matched controls; timing alone does not establish a collation or value oracle. Response size may change because of pagination, sorting, or errors. A field-name error reveals schema information but does not prove protected-data access.

Record the relationship path, unauthorized field, two control responses, and recovered canary prefix. Stop after the minimum proof; remove fixture records. Concurrent requests may reduce collection time but can contaminate an oracle through throttling or shared state, so establish the oracle sequentially first.

## Reference

https://www.elttam.com/blog/leaking-more-than-you-joined-for/
