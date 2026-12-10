"""Conservative Bash simple-command lexer for executable-prefix rules."""

import json
import posixpath
import re

ARITY = {
    "git": 2,
    "npm": 2,
    "docker": 2,
    "kubectl": 2,
    "terraform": 2,
    "npm run": 3,
    "docker compose": 3,
    "kubectl rollout": 3,
    "git config": 3,
    "gcloud": 3,
    "gh": 3,
    "aws": 3,
}
WRAPPERS = {"command", "builtin", "env", "exec", "eval"}
RESERVED = {
    "if",
    "then",
    "else",
    "elif",
    "fi",
    "for",
    "while",
    "until",
    "do",
    "done",
    "case",
    "esac",
    "select",
    "function",
    "time",
    "export",
    "declare",
    "local",
    "readonly",
    "typeset",
    "coproc",
    "!",
}

# Programs whose unrestricted flags can launch code or perform unbounded
# destructive operations. Match ARTEX's restriction for derived allow rules.
ALWAYS_ALLOW_DENIED = frozenset((
    "sh bash zsh dash ksh fish csh tcsh ash mksh rbash pwsh powershell python pypy ipython "
    "perl ruby irb node deno bun php lua luajit rscript tclsh wish expect awk gawk mawk nawk "
    "sed jshell osascript env command builtin exec eval source . nohup timeout nice ionice "
    "stdbuf setsid chroot unshare nsenter systemd-run su sudo doas pkexec runuser setpriv sg "
    "watch busybox toybox xargs parallel make gmake mapfile trap script find ssh scp sftp rsync "
    "socat ncat nc netcat flock strace ltrace gdb taskset chrt unbuffer rlwrap firejail bwrap "
    "proot proxychains torsocks tar zip vim vi nvim emacs less more man npm npx pnpm yarn "
    "bunx corepack pip pipx uv uvx poetry conda composer gem bundle bundler rake cargo go mvn "
    "gradle dotnet apt apt-get dpkg dnf yum rpm pacman apk brew snap flatpak docker docker-compose "
    "podman nerdctl kubectl helm ansible ansible-playbook terraform pulumi vagrant rm dd mkfs "
    "mkswap wipefs fdisk sfdisk parted shred truncate chmod chown kill pkill killall systemctl "
    "service iptables ip6tables nft ufw mount umount swapoff shutdown reboot poweroff halt init "
    "telinit crontab insmod rmmod modprobe"
).split())


def always_allow_prefix(tool_name, tool_input):
    from deadfall.guard.hardening import check_shell_pipe_denylist

    if tool_name not in ("bash", "Bash") or not isinstance(tool_input, dict):
        raise ValueError("always allow applies to Bash commands only")
    denied = check_shell_pipe_denylist(tool_input.get("command", ""))
    if denied:
        raise ValueError(denied)
    tokens = prefix(tool_input.get("command", ""))
    program = posixpath.basename(tokens[0]).lower()
    if program.startswith("mkfs."):
        program = "mkfs"
    else:
        program = program.rstrip("0123456789.") or program
    if program in ALWAYS_ALLOW_DENIED:
        raise ValueError(f"program {tokens[0]!r} cannot be always allowed")
    return tokens


def check_token(token):
    if (
        not isinstance(token, str)
        or not token
        or token.startswith("-")
        or any(c.isspace() or c in ";&|><`$()" for c in token)
    ):
        raise ValueError("argv tokens must be nonempty literal program/subcommand names")


def parse_pattern(pattern):
    tokens = json.loads(pattern) if isinstance(pattern, str) else pattern
    if not isinstance(tokens, list) or not 1 <= len(tokens) <= 8:
        raise ValueError("argv pattern must contain 1..8 tokens")
    for token in tokens:
        check_token(token)
    return tokens


def prefix_of(tokens):
    for size in range(len(tokens), 0, -1):
        if " ".join(tokens[:size]) in ARITY:
            return tokens[: min(ARITY[" ".join(tokens[:size])], len(tokens))]
    return tokens[:1]


def simple_words(command):
    if not isinstance(command, str):
        raise ValueError("command must be text")
    command = command.strip()
    words = []
    chars = []
    literal = True
    started = False
    quote = ""
    i = 0

    def finish():
        nonlocal chars, literal, started
        if started:
            words.append(("".join(chars), literal))
        chars = []
        literal = True
        started = False

    while i < len(command):
        c = command[i]
        if quote:
            if c == quote:
                quote = ""
            elif quote == '"' and c in "$`":
                raise ValueError("shell expansion")
            elif quote == '"' and c == "\\":
                literal = False
                i += 1
                if i >= len(command):
                    raise ValueError("unterminated escape")
                chars.extend(["\\", command[i]])
            else:
                chars.append(c)
        elif c in "'\"":
            quote = c
            started = True
        elif c == "#" and not started:
            end = command.find("\n", i)
            if end != -1 and command[end:].strip():
                raise ValueError("multiple commands")
            break
        elif c in "\r\n" or c in ";&|><`()$":
            raise ValueError("not a single simple command")
        elif c.isspace():
            finish()
        elif c == "\\":
            literal = False
            started = True
            i += 1
            if i >= len(command):
                raise ValueError("unterminated escape")
            chars.extend(["\\", command[i]])
        else:
            started = True
            chars.append(c)
            if c in "*?[]{}~":
                literal = False
            if c in "{}":
                raise ValueError("brace expansion or compound command")
        i += 1
    if quote:
        raise ValueError("unterminated quote")
    finish()
    if not words or words[0][0] in RESERVED or re.match(r"^[A-Za-z_][A-Za-z_0-9]*=", words[0][0]):
        raise ValueError("not a simple program invocation")
    if posixpath.basename(words[0][0]) in WRAPPERS:
        raise ValueError("wrapper invocation")
    return words


def prefix(command):
    words = simple_words(command)
    tokens = [value if literal else "\x00" for value, literal in words]
    result = prefix_of(tokens)
    for index, token in enumerate(result):
        if not words[index][1]:
            raise ValueError("nonliteral prefix")
        check_token(token)
    return result


def matches(pattern, tool_name, tool_input):
    if tool_name not in ("bash", "Bash") or not isinstance(tool_input, dict):
        return False
    try:
        return prefix(tool_input.get("command", "")) == parse_pattern(pattern)
    except (ValueError, TypeError):
        return False
