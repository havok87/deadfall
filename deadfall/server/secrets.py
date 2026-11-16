"""API display masking and destination-bound restoration; storage is unchanged."""
import copy
import json
from urllib.parse import urlsplit, urlunsplit
from fastapi import HTTPException

MASK = '__masked__'


def masked(value):
    return isinstance(value, str) and (value.startswith(MASK) or value == '********')


def restore(value, old, *, allow=True):
    if masked(value):
        if not allow or old in (None, '') or masked(old):
            raise HTTPException(400, 'masked credentials require the same saved destination; provide or clear the secret')
        return old
    if isinstance(value, dict):
        return {k:restore(v, (old or {}).get(k), allow=allow) for k,v in value.items()}
    if isinstance(value, list):
        return [restore(v, old[i] if isinstance(old,list) and i<len(old) else None, allow=allow) for i,v in enumerate(value)]
    return value


def hide_map(value):
    return {k:MASK if v else v for k,v in (value or {}).items()}


def mask_proxy(value):
    if not value:
        return value
    try:
        parsed=urlsplit(value)
        if parsed.username is None and parsed.password is None:
            return value
        return urlunsplit(parsed._replace(netloc=MASK+'@'+parsed.netloc.rsplit('@',1)[-1]))
    except ValueError:
        return MASK


def restore_proxy(value, old):
    if masked(value):
        return restore(value, old)
    if not value or MASK not in value:
        return value
    try:
        proposed, saved = urlsplit(value), urlsplit(old or '')
        if (proposed.scheme, proposed.netloc.rsplit('@',1)[-1], proposed.path,proposed.query) != (saved.scheme,saved.netloc.rsplit('@',1)[-1],saved.path,saved.query) or '@' not in saved.netloc:
            raise ValueError()
        return urlunsplit(proposed._replace(netloc=saved.netloc))
    except ValueError:
        raise HTTPException(400,'proxy destination changed; provide or clear its credentials')


def exec_display(spec):
    result=copy.deepcopy(spec or {})
    for key in ('env','headers'):
        if isinstance(result.get(key),dict):
            result[key]=hide_map(result[key])
    if 'proxy' in result:
        result['proxy']=mask_proxy(result['proxy'])
    return result


def exec_restore(spec, old, *, kind='', old_kind=''):
    old=old or {}
    identity=('url','method') if kind=='http' else ('command','code','argv','args','interpreter')
    same=kind==old_kind and all(spec.get(k,old.get(k))==old.get(k) for k in identity)
    merged={**old, **spec}
    for key in ('env','headers'):
        if key in merged:
            # Omitted credentials must not silently follow a destination edit.
            if not same and key not in spec and old.get(key):
                raise HTTPException(400,'destination changed; provide or explicitly clear credentials')
            merged[key]=restore(merged[key],old.get(key),allow=same)
    if 'proxy' in spec:
        merged['proxy']=restore_proxy(spec['proxy'],old.get('proxy'))
    return merged


def mcp_identity(config):
    args=config.get('args') or []
    if isinstance(args,str):
        args=json.loads(args)
    return (config.get('transport'), (config.get('url') or '').strip().rstrip('/'),
            (config.get('command') or '').strip(), args)
