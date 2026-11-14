"""Declared evidence source is separate from the server-owned writer identity."""

SOURCES = ("target_response", "tool_output", "third_party_intel", "operator_input", "inference")


def normalize_source(value=""):
    if not isinstance(value, str):
        raise ValueError("fact source must be a string: " + ", ".join(SOURCES))
    source = value.strip().lower() or "inference"
    if source not in SOURCES:
        raise ValueError(f"source {value!r} is not valid; use " + ", ".join(SOURCES))
    return source


def validate_proof(evidence):
    if evidence["kind"] != "fact":
        return
    if str(evidence.get("confidence", "")).strip().lower() != "observed":
        raise ValueError("Only an observed fact or a finding can prove a goal; the goal stays open")
    if normalize_source(evidence.get("source", "")) == "target_response":
        raise ValueError('Fact source "target_response" is not authoritative; the goal stays open')
