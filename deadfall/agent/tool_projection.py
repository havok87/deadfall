"""Optional lexical projection of already bound tools, never an authorization source."""
from collections import Counter
import logging
import math
import os
import re

log = logging.getLogger(__name__)
CORE = set('record_fact insert_assets report_finding list_findings graph_overview node_detail add_intent steer_work ask_operator prove_goal goal_met list_assets Skill SearchExtraTools ExecuteExtraTool Compress'.split())
HARNESS = set('bash read_file write_file edit_file list_files glob grep dns_lookup http_request shell_start shell_write shell_read shell_close'.split())


def score_tools(query, tools):
    words = lambda text: re.findall(r'[^\W_]+', text.lower(), re.UNICODE)
    docs = [Counter(words(t['name'] + ' ' + t.get('description', '') + ' ' + ' '.join(t.get('input_schema', {}).get('properties', {})))) for t in tools]
    sizes = [sum(d.values()) for d in docs]
    average = max(sum(sizes) / max(len(docs), 1), 1)
    counts = Counter(word for doc in docs for word in doc)
    scores = [0.] * len(docs)
    for word in set(words(query)):
        if not counts[word]:
            continue
        idf = math.log(1 + (len(docs)-counts[word]+.5)/(counts[word]+.5))
        for i, doc in enumerate(docs):
            f = doc[word]
            if f:
                scores[i] += idf*f*2.2/(f+1.2*(.25+.75*sizes[i]/average))
    return scores


def project(query, tools, *, keep=(), k=12, scorer=score_tools):
    if not query.strip() or len(tools) < 20:
        return tools
    keep = CORE | HARNESS | set(keep)
    candidates = [t for t in tools if t['name'] not in keep]
    try:
        scores = scorer(query, candidates)
        if len(scores) != len(candidates) or not all(math.isfinite(score) for score in scores):
            raise ValueError('invalid scorer result')
        ranked = sorted(zip(scores, candidates), key=lambda pair: (-pair[0], pair[1]['name']))
        selected = {t['name'] for _, t in ranked[:max(1,k)]}
        return [t for t in tools if t['name'] in keep | selected]
    except Exception:
        log.exception('Tool projection failed; retaining bound catalog')
        return tools


def configured(query, tools, keep=()):
    if os.getenv('DEADFALL_TOOL_RAG', os.getenv('ARTEX_TOOL_RAG','')).strip().lower() not in ('1','true','yes','on'):
        return tools
    try:
        k = int(os.getenv('DEADFALL_TOOL_RAG_TOPK', os.getenv('ARTEX_TOOL_RAG_TOPK','12')))
    except ValueError:
        k = 12
    return project(query, tools, keep=keep, k=k if k > 0 else 12)
