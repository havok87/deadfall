"""Literal destination operands for common network commands, without execution."""
from __future__ import annotations

import posixpath
import re


_VALUES = {
    "curl": set("""-A -b -c -d -D -e -E -F -H -K -m -o -r -T -u -U -w -x -X -y -Y
        --user-agent --cookie --cookie-jar --data --data-raw --data-binary --data-urlencode
        --dump-header --referer --cert --form --header --config --max-time --output --range
        --upload-file --user --proxy-user --write-out --proxy --request --speed-time --speed-limit
        --connect-timeout --retry --retry-delay --cacert --capath --key --cert-type --key-type
        --resolve --connect-to --interface --limit-rate --output-dir --proto --proto-default""".split()),
    "wget": set("""-O -o -a -P -t -T -U -e -i --output-document --output-file --append-output
        --directory-prefix --tries --timeout --user-agent --execute --input-file --header
        --post-data --post-file --user --password --http-user --http-password --proxy-user
        --proxy-password --ca-certificate --certificate --private-key --limit-rate""".split()),
    "nmap": set("""-p -oN -oX -oS -oG -oA -iL -iR -S -e -g -D -sI -b
        --ports --exclude --excludefile --script --script-args --script-args-file
        --datadir --servicedb --versiondb --source-port --source-ip --dns-servers
        --min-rate --max-rate --min-parallelism --max-parallelism --min-hostgroup
        --max-hostgroup --max-retries --host-timeout --scan-delay --max-scan-delay
        --min-rtt-timeout --max-rtt-timeout --initial-rtt-timeout --stats-every
        --data --data-string --data-length --ttl --mtu --spoof-mac --proxies""".split()),
    "nc": set("""-w -W -q -i -s -p -e -c -x -X -P --wait --idle-timeout --source --source-port
        --proxy --proxy-type --proxy-auth --exec --sh-exec --ssl-cert --ssl-key""".split()),
    "ping": set("-c -i -W -w -s -t -I -S -p -Q -M -l".split()),
}
_ALIASES = {"ncat": "nc", "netcat": "nc", "ping6": "ping"}
_WRAPPERS = {
    "sudo": {"-u", "-g", "-h", "-p", "-C", "-T", "-R", "-D", "--user", "--group", "--host"},
    "env": {"-u", "--unset", "-C", "--chdir"},
    "command": set(), "exec": {"-a"}, "nohup": set(), "nice": {"-n"},
    "timeout": {"-s", "--signal", "-k", "--kill-after"},
}


def _arguments(words, values):
    """Separate positional operands from known option values (including -ovalue)."""
    positional = []
    i = 0
    while i < len(words):
        word = words[i]
        if word == "--":
            return positional + words[i + 1:]
        if word in values:
            i += 2
            continue
        if word.startswith("-"):
            # Unknown flags are not destinations; their following operands are
            # still inspected. Do not guess an arity that could hide a host.
            i += 1
            continue
        positional.append(word)
        i += 1
    return positional


def _unwrap(words):
    while words:
        if re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*=.*", words[0]):
            words = words[1:]
            continue
        name = posixpath.basename(words[0])
        if name not in _WRAPPERS:
            break
        values = _WRAPPERS[name]
        i = 1
        while i < len(words) and words[i].startswith("-"):
            if words[i] == "--":
                i += 1
                break
            i += 2 if words[i] in values else 1
        if name == "timeout":
            i += 1  # Duration, not a destination or executable.
        words = words[i:]
    return words


def _command_targets(words, depth):
    words = _unwrap(words)
    if not words:
        return []
    name, args = posixpath.basename(words[0]), words[1:]
    if name in ("sh", "bash", "zsh", "dash") and depth < 3:
        for index, arg in enumerate(args[:-1]):
            if arg.startswith("-") and "c" in arg[1:] and not arg.startswith("--"):
                return operands(args[index + 1], depth + 1)
        return []
    name = _ALIASES.get(name, name)
    if name not in _VALUES:
        return []
    if name == "nc" and any(a in ("-l", "--listen") or (a.startswith("-") and not a.startswith("--") and "l" in a[1:])
                            for a in args):
        return []  # Listen operands name a local socket, not a remote target.
    # curl's --url accepts destinations without a scheme as well.
    explicit = []
    if name == "curl":
        cleaned = []
        i = 0
        while i < len(args):
            if args[i] == "--url" and i + 1 < len(args):
                explicit.append(args[i + 1])
                i += 2
            elif args[i].startswith("--url="):
                explicit.append(args[i].partition("=")[2])
                i += 1
            else:
                cleaned.append(args[i])
                i += 1
        args = cleaned
    positional = explicit + _arguments(args, _VALUES[name])
    if name == "nc":
        if not positional:
            return []
        port = int(positional[1]) if len(positional) > 1 and positional[1].isdigit() else None
        return [(positional[0], port)]
    if name in ("curl", "wget"):
        return [(raw if "://" in raw else "http://" + raw, None) for raw in positional]
    return [(raw, None) for raw in positional]


def _tokens(command):
    """Preserve command boundaries, including the newline after a comment."""
    tokens, word = [], []
    quote, started = "", False
    i = 0

    def finish():
        nonlocal word, started
        if started:
            tokens.append(("word", "".join(word)))
        word, started = [], False

    while i < len(command):
        char = command[i]
        if char == "\\" and quote != "'" and i + 1 < len(command):
            following = command[i + 1]
            if not quote or following in '$`"\\\n':
                if following != "\n":
                    word.append(following)
                    started = True
                i += 2
                continue
        if quote:
            if char == quote:
                quote = ""
            else:
                word.append(char)
        elif char in "'\"":
            quote, started = char, True
        elif char == "#" and not started:
            end = command.find("\n", i)
            if end < 0:
                break
            i = end
            continue
        elif char in " \t\r":
            finish()
        elif char in ";&|()<>\n":
            finish()
            if char in "<>":
                end = i + 1
                while end < len(command) and command[end] in "<>&":
                    end += 1
                tokens.append(("operator", command[i:end]))
                i = end
                continue
            tokens.append(("operator", char))
        else:
            word.append(char)
            started = True
        i += 1
    if quote:
        return []
    finish()
    return tokens


def operands(command, depth=0):
    if not isinstance(command, str):
        return []
    tokens = _tokens(command)
    commands, words = [], []
    i = 0
    while i < len(tokens):
        kind, token = tokens[i]
        if kind == "operator" and token and all(c in ";&|()\n" for c in token):
            commands.append(words)
            words = []
        elif kind == "operator" and token.startswith((">", "<")):
            if words and words[-1].isdigit():
                words.pop()  # Optional redirection file descriptor.
            i += 1  # A redirected filename is not a remote operand.
        else:
            words.append(token)
        i += 1
    commands.append(words)
    return [target for words in commands for target in _command_targets(words, depth)]
