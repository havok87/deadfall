"""Render the field, json, if and range syntax advertised by the webhook editor."""

import json
import re
from datetime import UTC, datetime
from string import Template


def context(payload):
    items = payload.get("findings") or [payload]
    result = dict(payload)
    result.update(
        {
            "Title": payload.get("name", "DEADFALL notification"),
            "Batch": len(items) > 1,
            "Count": len(items),
            "HomeURL": payload.get("home_url", ""),
            "SentAt": datetime.now(UTC).isoformat(),
            "Items": [
                {
                    **item,
                    "Name": item.get("name", ""),
                    "VulnClass": item.get("vulnclass", ""),
                    "Severity": item.get("severity", ""),
                    "Summary": item.get("summary", ""),
                    "Assets": item.get("assets", []),
                    "DetailURL": item.get("url", ""),
                    "StatusLabel": item.get("status", ""),
                }
                for item in items
            ],
        }
    )
    return result


def render(template, payload):
    data = context(payload)
    parts = re.split(r"({{.*?}})", template, flags=re.S)

    def value(expression, current):
        expression = expression.strip()
        if expression.startswith("json "):
            return json.dumps(value(expression[5:], current), ensure_ascii=False, default=str)
        if expression.startswith("not "):
            return not value(expression[4:], current)
        obj = data if expression.startswith("$.") else current
        path = expression[2:] if expression.startswith("$.") else expression.removeprefix(".")
        if not path:
            return obj
        for field in path.split("."):
            obj = obj.get(field, "") if isinstance(obj, dict) else ""
        return obj

    def block(index=0):
        nodes = []
        while index < len(parts):
            part = parts[index]
            index += 1
            if not part.startswith("{{"):
                nodes.append(("text", part))
                continue
            expression = part[2:-2].strip()
            if expression in ("else", "end"):
                return nodes, index, expression
            kind, _, argument = expression.partition(" ")
            if kind in ("range", "if", "with"):
                children, index, closing = block(index)
                alternate = []
                if closing == "else":
                    alternate, index, closing = block(index)
                if closing != "end":
                    raise ValueError(f"unclosed template {kind}")
                nodes.append((kind, argument, children, alternate))
            else:
                nodes.append(("value", expression))
        return nodes, index, ""

    def execute(nodes, current):
        output = []
        for kind, *node in nodes:
            if kind == "text":
                output.append(node[0])
            elif kind == "value":
                result = value(node[0], current)
                output.append(str(result).lower() if isinstance(result, bool) else str(result))
            else:
                result = value(node[0], current)
                if kind == "range" and result:
                    for item in result.values() if isinstance(result, dict) else result:
                        output.append(execute(node[1], item))
                else:
                    output.append(
                        execute(node[1] if result else node[2], result if kind == "with" and result else current)
                    )
        return "".join(output)

    nodes, _, closing = block()
    if closing:
        raise ValueError(f"unexpected template {closing}")
    return Template(execute(nodes, data)).safe_substitute(payload)
