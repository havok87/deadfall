"""Compile the upstream asset DSL to parameterized PostgreSQL predicates."""

from __future__ import annotations

import re

STRINGS = {
    x: x
    for x in "domain root_domain ip url page_title icp service_name app_name bundle_id category app_icp method service_type record_type".split()
}
STRINGS["title"] = "page_title"
ARRAYS = dict.fromkeys(["technology", "technologies", "tech"], "technologies")
NUMBERS = {"port": "port", "status": "status_code", "status_code": "status_code", "company_id": "company_id"}
FIELDS = STRINGS.keys() | ARRAYS.keys() | NUMBERS.keys() | {"task_id"}
TOKEN = re.compile(r'\s*(\(|\)|[A-Za-z_][\w]*(?:==|!=|>=|<=|>|<|=)(?:"[^"]*"|[^\s()]+)|"[^"]*"|[^\s()]+)')


def compile_dsl(text: str, *, base: int = 0) -> tuple[str, list]:
    tokens = TOKEN.findall(text)
    args: list = []
    pos = 0

    def bind(value):
        args.append(value)
        return f"${base + len(args)}"

    def leaf(token):
        match = re.fullmatch(r"([A-Za-z_]\w*)(==|!=|>=|<=|>|<|=)(.*)", token)
        if not match or match[1].lower() not in FIELDS:
            ref = bind("%" + token.strip('"') + "%")
            cols = [
                "domain",
                "root_domain",
                "ip",
                "url",
                "page_title",
                "icp",
                "service_name",
                "app_name",
                "app_description",
            ]
            parts = [f"{c} ILIKE {ref}" for c in cols]
            parts += [
                f"EXISTS (SELECT 1 FROM unnest({c}) t(v) WHERE v ILIKE {ref})"
                for c in ["technologies", "bound_domains"]
            ]
            return "(" + " OR ".join(parts) + ")"
        field, op, value = match[1].lower(), match[2], match[3].strip('"')
        if field == "task_id":
            return f"{bind(int(value))} = ANY(task_ids)"
        if field in NUMBERS:
            return f"{NUMBERS[field]} {'=' if op == '==' or field == 'company_id' else op} {bind(int(value))}"
        if op not in ("=", "==", "!="):
            raise ValueError(f"{field} does not support {op}")
        if field in ARRAYS:
            column = ARRAYS[field]
            if op == "=":
                return f"EXISTS (SELECT 1 FROM unnest({column}) t(v) WHERE v ILIKE {bind('%' + value + '%')})"
            clause = f"{bind(value)} = ANY({column})"
            return f"NOT ({clause})" if op == "!=" else clause
        return (
            f"{STRINGS[field]} "
            + {"=": "ILIKE", "==": "=", "!=": "NOT ILIKE"}[op]
            + " "
            + bind(value if op == "==" else "%" + value + "%")
        )

    def atom():
        nonlocal pos
        if pos >= len(tokens) or tokens[pos].upper() in ("AND", "OR", ")"):
            raise ValueError("incomplete DSL expression")
        token = tokens[pos]
        pos += 1
        if token != "(":
            return leaf(token)
        result = expression()
        if pos >= len(tokens) or tokens[pos] != ")":
            raise ValueError("missing closing parenthesis")
        pos += 1
        return f"({result})"

    def conjunction():
        nonlocal pos
        result = atom()
        while pos < len(tokens) and tokens[pos].upper() == "AND":
            pos += 1
            result = f"({result}) AND ({atom()})"
        return result

    def expression():
        nonlocal pos
        result = conjunction()
        while pos < len(tokens) and tokens[pos].upper() == "OR":
            pos += 1
            result = f"({result}) OR ({conjunction()})"
        return result

    result = expression() if tokens else "TRUE"
    if pos != len(tokens):
        raise ValueError("unexpected content in DSL expression")
    return result, args
