# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements.  See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership.  The ASF licenses this file
# to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance
# with the License.  You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.

"""Public-surface embargo scrub (skill-contributed).

Refuses a public write that carries embargoed security language before the
coordinated disclosure: a CVE id, a vulnerability class, "security fix", an
advisory, ... (the canonical list, :data:`TERMS`, is
``tools/vcs/src/magpie_vcs/publication.py``'s ``DEFAULT_TERMS``; a test keeps
them equal). It covers what reaches readers outside the project:

- ``git commit`` / ``git tag`` / ``git merge`` messages (``-m``, ``-F``);
- ``gh pr create|edit|review|comment|merge|close``,
  ``gh issue create|edit|comment|close`` and ``gh release create`` titles,
  bodies, comments and notes, inline or from a file;
- ``gh api`` writes (fields and ``--input``); a GraphQL call is never exempt.

It is the shared-engine form of the Claude Code mod
``plugins/magpie-security/hooks/public-surface-scrub.ts``. That mod runs only
under Claude Code, so before this guard a Codex or Antigravity session could
post the same text unchecked. The rules follow the mod:

- a human sets ``MAGPIE_ALLOW_EMBARGO_TERMS=1`` before the session (in the
  hook's environment; never taken from the command) to allow it;
- a write to the project's private tracker (``tracker_repo``) passes, named
  with ``--repo`` or run in a checkout whose remote is the tracker;
- with ``upstream_repo`` known, a write to another repository (not upstream,
  not a fork of it) passes;
- on the framework repository (``apache/magpie``) its own identifiers (skill,
  tool and file names) are cut out first and the bare word "CVE" passes when
  the target is trusted; a CVE id and "security fix" never do;
- text the guard cannot read before it is posted (``$VAR``, ``$(...)``, a
  backtick, stdin, ``--fill``, ``--amend`` with no new message) is refused.

An exemption counts only when nothing on the line can steer the command to
another repository: no ``GH_*``/``GIT_*`` repository variable on the command or
in the hook's environment, no wrapper, and nothing before it on the line but
plain ``cd <dir> &&`` steps. Otherwise the text is scanned. The project
configuration is read as the mod reads it (``.apache-magpie-local``,
``.git/apache-magpie``, ``.apache-magpie-overrides``, then ``user.md``).

Discovered by the agent-guard dispatcher; uses only ``ctx`` and the stdlib.
"""

import os
import re

TRIGGERS = ["git", "gh"]

FRAMEWORK_REPO = "apache/magpie"
ALLOW_ENV = "MAGPIE_ALLOW_EMBARGO_TERMS"

TERMS = (
    ("CVE id", r"\bCVE-\d{4}-\d{4,}\b"),
    ("CVE", r"\bCVEs?\b"),
    ("vulnerability", r"\bvulnerab(?:le|ility|ilities)\b"),
    ("security fix", r"\bsecurity[\s_-]+fix(?:es|ed)?\b"),
    ("advisory", r"\badvisor(?:y|ies)\b"),
    ("security@", r"\bsecurity@"),
    ("CVE-tool URL", r"cveprocess\.apache\.org"),
    ("exploit", r"\bexploit(?:s|able|ed)?\b"),
    ("SSRF", r"\bSSRF\b"),
    ("XSS", r"\bXSS\b"),
    ("CSRF", r"\bCSRF\b"),
    ("RCE", r"\bRCE\b"),
    ("SQL injection", r"\bSQL[\s_-]+injection\b"),
    ("path traversal", r"\b(?:path|directory)[\s_-]+traversal\b"),
    ("remote code execution", r"\b(?:remote|arbitrary)[\s_-]+code[\s_-]+execution\b"),
    ("privilege escalation", r"\bprivilege[\s_-]+escalation\b"),
    ("auth bypass", r"\b(?:auth|authentication|authorization)[\s_-]+bypass\b"),
    ("buffer overflow", r"\b(?:buffer|heap|stack)[\s_-]+overflow\b"),
    ("use-after-free", r"\buse[\s_-]+after[\s_-]+free\b"),
)
ALWAYS_SCANNED_TERMS = ("CVE id", "security fix")
FRAMEWORK_ALLOWED_TERMS = ("CVE",)
FRAMEWORK_IDENTIFIERS = (
    "magpie-security:cve-allocate",
    "magpie-security-cve-allocate",
    "security-cve-allocate",
    "cve-allocate",
    "cve_allocate",
    "magpie-repo-health:dependency-vulnerability-audit",
    "magpie-dependency-vulnerability-audit",
    "dependency-vulnerability-audit",
    "generate-cve-json",
    "generate_cve_json",
    "cve-tool-vulnogram",
    "cve-tool",
    "cve_tool",
    "cve-org",
    "cve-check-published",
    "cve-record-fetch",
    "cve-record-update",
    "advisory-comment",
    "advisory-comments",
    "advisory-view",
    "github-advisory.md",
    "advisory-records.md",
    "advisory-closeout-apply.md",
    "advisory-url-capture.md",
    "post-advisory-records.md",
    "advisory.py",
    "cve-record-comments.md",
    "cve-regen-push.md",
    "cve-json-fallback.md",
    "cve-tooling.md",
    "step-c-cve-tool.md",
    "cve-allocation-config.md",
    "cve-json-config.toml",
    "cve-json-config-providers.toml",
)

_TERM_RULES = tuple((name, re.compile(pattern, re.IGNORECASE)) for name, pattern in TERMS)
_IDENTIFIER_RULES = tuple(
    re.compile(r"(?<![A-Za-z0-9_:-])" + re.escape(ident) + r"(?![A-Za-z0-9_-])")
    for ident in sorted(FRAMEWORK_IDENTIFIERS, key=len, reverse=True)
)

# Variables that point git or gh at another repository than the directory's.
_REDIRECT_ENV = (
    "GH_REPO",
    "GH_HOST",
    "GH_CONFIG_DIR",
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_NAMESPACE",
    "GIT_CEILING_DIRECTORIES",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_CONFIG_COUNT",
)
# A shell expansion or substitution: the text is not known until the shell runs.
_DYNAMIC = re.compile(r"\$[A-Za-z_{(\[]|`|[<>]\(")
_SUBSTITUTION = re.compile(r"\$\(|`|[<>]\(")
_MUTATION = re.compile(r"\bmutation\b")
# `cd <plain dir> &&` steps, the only thing that may stand before the command.
_CD_PREFIX = re.compile(r"^\s*((?:cd\s+[^\s;&|<>()$`'\"\\]+\s*&&\s*)*)")
_CD_STEP = re.compile(r"cd\s+([^\s;&|<>()$`'\"\\]+)")
_SLUG = re.compile(r"^[a-z0-9_.-]+/[a-z0-9_.-]+$")
_API_REPO = re.compile(r"^/?repos/([^/{}]+)/([^/{}?]+)")

# gh write commands: (group, verb) -> (text flags, file flags, dynamic-only flags).
# A flag is (short, long); short may be None.
_GH_WRITES = {
    ("pr", "create"): (
        (("-t", "--title"), ("-b", "--body")),
        (("-F", "--body-file"),),
        ("--fill", "--fill-first", "--fill-verbose", "-f"),
    ),
    ("pr", "edit"): ((("-t", "--title"), ("-b", "--body")), (("-F", "--body-file"),), ()),
    ("pr", "review"): ((("-b", "--body"),), (("-F", "--body-file"),), ()),
    ("pr", "comment"): ((("-b", "--body"),), (("-F", "--body-file"),), ()),
    ("pr", "merge"): ((("-t", "--subject"), ("-b", "--body")), (("-F", "--body-file"),), ()),
    ("pr", "close"): ((("-c", "--comment"),), (), ()),
    ("issue", "create"): ((("-t", "--title"), ("-b", "--body")), (("-F", "--body-file"),), ()),
    ("issue", "edit"): ((("-t", "--title"), ("-b", "--body")), (("-F", "--body-file"),), ()),
    ("issue", "comment"): ((("-b", "--body"),), (("-F", "--body-file"),), ()),
    ("issue", "close"): ((("-c", "--comment"),), (), ()),
    ("release", "create"): ((("-t", "--title"), ("-n", "--notes")), (("-F", "--notes-file"),), ()),
}
_GIT_WRITES = {
    "commit": ((("-m", "--message"),), (("-F", "--file"),)),
    "tag": ((("-m", "--message"),), (("-F", "--file"),)),
    "merge": ((("-m", "--message"),), (("-F", "--file"),)),
}
# A commit that reuses a message the guard cannot see.
_GIT_REUSE = ("-C", "-c", "--reuse-message", "--reedit-message")


class _Dynamic(Exception):
    """Text that only the shell would produce."""


def find_terms(text, framework_target=False, framework_words=False):
    """The term labels found in ``text``, as ``findForbiddenTerms`` in the mod."""
    if not text:
        return []
    scanned = text
    if framework_target:
        for rule in _IDENTIFIER_RULES:
            scanned = rule.sub(" ", scanned)
    found = []
    for name, rule in _TERM_RULES:
        if framework_target and framework_words and name in FRAMEWORK_ALLOWED_TERMS:
            continue
        subject = text if name in ALWAYS_SCANNED_TERMS else scanned
        if rule.search(subject):
            found.append(name)
    return found


def _flag_values(argv, flags, clusters=False):
    """Every value of the flags in ``flags``: ``-x v``, ``-xv``, ``--long v``, ``--long=v``.

    With ``clusters`` (git), a value flag may also end a cluster of short
    flags: ``-am msg`` and ``-amsg`` both give ``-m`` its value."""
    shorts = {f[0] for f in flags if f[0]}
    longs = {f[1] for f in flags}
    values = []
    i = 0
    while i < len(argv):
        tok = argv[i]
        if tok == "--":
            break
        if tok in shorts or tok in longs:
            if i + 1 < len(argv):
                values.append(argv[i + 1])
            i += 2
            continue
        name, eq, value = tok.partition("=")
        if eq and name in longs:
            values.append(value)
        elif not tok.startswith("--") and len(tok) > 2 and tok[0] == "-":
            letters = tok[1:] if clusters else tok[1]
            for n, letter in enumerate(letters):
                if "-" + letter in shorts:
                    attached = tok[n + 2 :]
                    if attached:
                        values.append(attached)
                    elif i + 1 < len(argv):
                        values.append(argv[i + 1])
                        i += 1
                    break
        i += 1
    return values


def _read(path, base):
    if path == "-" or _DYNAMIC.search(path):
        raise _Dynamic
    full = os.path.expanduser(path)
    if base and not os.path.isabs(full):
        full = os.path.join(base, full)
    with open(full, encoding="utf-8", errors="replace") as fh:
        return fh.read()


def _gh_texts(ctx, sub, base):
    """(command label, texts, target slug or None, is_graphql) for a gh write, or None."""
    argv = ctx.argv
    if sub and sub in _GH_WRITES:
        inline, files, dynamic_flags = _GH_WRITES[sub]
        if any(tok in dynamic_flags or tok.split("=")[0] in dynamic_flags for tok in argv):
            raise _Dynamic
        texts = _flag_values(argv, inline)
        for path in _flag_values(argv, files):
            texts.append(_read(path, base))
        target = ctx.opt("-R", "--repo")
        return f"gh {sub[0]} {sub[1]}", texts, target, False
    if "api" not in argv:
        return None
    rest = argv[argv.index("api") + 1 :]
    method = None
    endpoint = None
    texts = []
    wrote = False
    i = 0
    while i < len(rest):
        tok = rest[i]
        nxt = rest[i + 1] if i + 1 < len(rest) else None
        if tok in ("-X", "--method"):
            method, i = (nxt or "").upper(), i + 2
            continue
        if tok.startswith("--method="):
            method, i = tok.split("=", 1)[1].upper(), i + 1
            continue
        if (
            tok in ("-f", "-F", "--field", "--raw-field")
            or (tok[:2] in ("-f", "-F") and len(tok) > 2 and not tok.startswith("--"))
            or tok.startswith(("--field=", "--raw-field="))
        ):
            if tok in ("-f", "-F", "--field", "--raw-field"):
                field, i = nxt or "", i + 2
            else:
                field = tok.split("=", 1)[1] if tok.startswith("--") else tok[2:]
                i += 1
            wrote = True
            _, _, value = field.partition("=")
            if tok.startswith(("-F", "--field")) and value.startswith("@"):
                texts.append(_read(value[1:], base))
            else:
                texts.append(value)
            continue
        if tok == "--input" or tok.startswith("--input="):
            path = nxt if tok == "--input" else tok.split("=", 1)[1]
            i += 2 if tok == "--input" else 1
            wrote = True
            texts.append(_read(path or "-", base))
            continue
        if tok in (
            "-H",
            "--header",
            "-q",
            "--jq",
            "-t",
            "--template",
            "--cache",
            "-p",
            "--preview",
            "--hostname",
        ):
            i += 2
            continue
        if not tok.startswith("-") and endpoint is None:
            endpoint = tok
        i += 1
    graphql = endpoint is not None and endpoint.strip("/") == "graphql"
    if not graphql and not wrote and method in (None, "GET", "HEAD"):
        return None
    if method in ("GET", "HEAD") and not graphql:
        return None
    target = None
    match = _API_REPO.match(endpoint or "")
    if match:
        target = f"{match.group(1)}/{match.group(2)}"
    return "gh api", texts, target, graphql


def _git_texts(ctx, sub, argv, base):
    inline, files = _GIT_WRITES[sub]
    texts = _flag_values(argv, inline, clusters=True)
    paths = _flag_values(argv, files, clusters=True)
    for path in paths:
        texts.append(_read(path, base))
    if sub == "commit":
        if any(
            tok in _GIT_REUSE or tok.startswith(("--reuse-message=", "--reedit-message=")) for tok in argv
        ):
            raise _Dynamic
        if "--amend" in argv and not texts and not paths and "--no-edit" in argv:
            raise _Dynamic
    return f"git {sub}", texts


def _clean_slug(raw):
    if not raw:
        return None
    value = raw.strip().strip("`'\"").strip().lower()
    if value.startswith(("todo", "<", "not used", "not_used")) or value in ("none", "n/a", "-"):
        return None
    match = re.match(r"^([a-z0-9_.-]+/[a-z0-9_.-]+)", value)
    return match.group(1) if match else None


def _manifest_value(text, key):
    match = re.search(r"\|\s*`?" + key + r"`?\s*\|\s*`?([^`|\r\n]+)`?", text, re.IGNORECASE) or re.search(
        r"^\s*" + key + r":\s*`?([^`\r\n#]+)`?", text, re.IGNORECASE | re.MULTILINE
    )
    return match.group(1) if match else None


def _git_dir(directory):
    """The repository's git directory and its common directory, as paths."""
    dot_git = os.path.join(directory, ".git")
    if os.path.isdir(dot_git):
        return dot_git, dot_git
    try:
        with open(dot_git, encoding="utf-8", errors="replace") as fh:
            match = re.search(r"gitdir:\s*([^\r\n]+)", fh.read(), re.IGNORECASE)
    except OSError:
        return None, None
    if not match:
        return None, None
    gitdir = os.path.normpath(os.path.join(directory, match.group(1).strip()))
    common = re.sub(r"[\\/]worktrees[\\/][^\\/]+$", "", gitdir)
    return gitdir, common


def _project_config(directory):
    """``(tracker_repo, upstream_repo)`` as the mod's ``resolveProjectConfig`` finds them."""
    tracker = upstream = None
    candidates = []
    if directory:
        _, common = _git_dir(directory)
        if common:
            candidates.append(os.path.join(common, "apache-magpie", "project.md"))
        for rel in (
            ".apache-magpie-local/project.md",
            ".git/apache-magpie/project.md",
            ".apache-magpie-overrides/project.md",
            "../.apache-magpie-local/project.md",
            "../.apache-magpie-overrides/project.md",
            ".apache-magpie-local/user.md",
            ".apache-magpie-overrides/user.md",
        ):
            candidates.append(os.path.join(directory, rel))
    candidates.append(os.path.expanduser("~/.config/apache-magpie/user.md"))
    for path in candidates:
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError:
            continue
        tracker = tracker or _clean_slug(_manifest_value(text, "tracker_repo"))
        upstream = upstream or _clean_slug(_manifest_value(text, "upstream_repo"))
        if tracker and upstream:
            break
    return tracker, upstream


def _remote_slugs(directory):
    """Every ``owner/name`` the checkout's remotes name, or None when none can be read."""
    if not directory:
        return None
    gitdir, common = _git_dir(directory)
    for candidate in (common, gitdir):
        if not candidate:
            continue
        try:
            with open(os.path.join(candidate, "config"), encoding="utf-8", errors="replace") as fh:
                text = fh.read().lower()
        except OSError:
            continue
        slugs = []
        for raw in re.findall(r"url\s*=\s*([^\r\n]+)", text):
            url = raw.strip().strip("\"'")
            url = re.sub(r"\s+[#;].*$", "", url).rstrip("/")
            url = re.sub(r"\.git$", "", url)
            match = re.search(r"[:/]([a-z0-9_.-]+/[a-z0-9_.-]+)$", url)
            if match:
                slugs.append(match.group(1))
        if slugs:
            return slugs
    return None


def _same_or_fork(slug, upstream):
    name = upstream.split("/", 1)[1] if "/" in upstream else upstream
    return slug == upstream or slug.endswith("/" + name)


def _line_context(ctx):
    """The directory the command runs in, and whether anything on the line may steer it.

    Only plain ``cd <dir> &&`` steps may come before the command; anything
    else (another command, ``;``, a pipe, a wrapper) makes the line untrusted.
    """
    line = getattr(ctx.seg, "command", "") or ""
    raw = (ctx.raw or "").strip()
    directory = ctx.cwd
    prefix = _CD_PREFIX.match(line)
    head = prefix.group(1) if prefix else ""
    rest = line[len(head) :].strip()
    steerable = bool(getattr(ctx.seg, "wrapped", False)) or bool(ctx.seg.env)
    if not rest or not raw or not _same_command(rest, raw):
        steerable = True
    for step in _CD_STEP.findall(head):
        step = os.path.expanduser(step)
        directory = step if os.path.isabs(step) else os.path.join(directory or "", step)
    if any(os.environ.get(name) for name in _REDIRECT_ENV):
        steerable = True
    return (os.path.normpath(directory) if directory else None), steerable


def _same_command(rest, raw):
    """Whether ``rest`` is this one segment and nothing more (no other command after it)."""
    squash = lambda s: re.sub(r"[\s'\"\\]+", "", s)  # noqa: E731
    return squash(rest) == squash(raw)


def _git_args(argv):
    """``(subcommand, args after it, -C directory or None)`` for a git call."""
    i, directory = 1, None
    while i < len(argv):
        tok = argv[i]
        if tok == "-C" and i + 1 < len(argv):
            directory = argv[i + 1] if directory is None else os.path.join(directory, argv[i + 1])
            i += 2
            continue
        if tok in ("-c", "--git-dir", "--work-tree", "--namespace", "--exec-path") and i + 1 < len(argv):
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        return tok, argv[i + 1 :], directory
    return None, [], directory


def _deny(label, terms):
    listed = ", ".join(f"`{t}`" for t in terms)
    return (
        f"agent-guard[public-surface-scrub]: blocked public-surface command ({label}). "
        f"Found forbidden security disclosure term(s): {listed}. Public commits, tags, PR "
        "descriptions and comments must describe the change in neutral functional terms, "
        "without CVE ids or vulnerability classes, until the coordinated disclosure advisory "
        "has shipped. If this is legitimate post-disclosure maintenance, ask an Apache Magpie "
        "security-team maintainer to review it."
    )


def _deny_dynamic(label):
    return (
        f"agent-guard[public-surface-scrub]: blocked public-surface command ({label}) with "
        "indeterminate dynamic input. Text built from variables, command substitution, stdin "
        "or automated reuse (--amend, --fill) cannot be checked before it is published. "
        "Give the text explicitly or in a file (-F <file>)."
    )


def guard(ctx):
    if os.environ.get(ALLOW_ENV) == "1":
        return None
    argv = ctx.argv
    if not argv:
        return None
    directory, steerable = _line_context(ctx)
    dynamic = unreadable = False
    label, target, graphql, texts = " ".join(argv[:3]), None, False, []
    try:
        if argv[0] == "git":
            sub, args, git_c = _git_args(argv)
            if sub not in _GIT_WRITES:
                return None
            label = f"git {sub}"
            if git_c:
                git_c = os.path.expanduser(git_c)
                directory = git_c if os.path.isabs(git_c) else os.path.join(directory or "", git_c)
            if any(
                tok in ("--git-dir", "--work-tree") or tok.startswith(("--git-dir=", "--work-tree="))
                for tok in argv
            ):
                steerable = True
            label, texts = _git_texts(ctx, sub, args, directory)
        elif argv[0] == "gh":
            sub = ctx.gh_subcommand()
            if sub in _GH_WRITES:
                label, target = f"gh {sub[0]} {sub[1]}", ctx.opt("-R", "--repo")
            found = _gh_texts(ctx, sub, directory)
            if found is None:
                return None
            label, texts, target, graphql = found
        else:
            return None
        if graphql and not any(_MUTATION.search(text) for text in texts):
            return None
        # GraphQL names its own variables `$name`; only a shell substitution is unknown there.
        shell = _SUBSTITUTION if graphql else _DYNAMIC
        dynamic = any(shell.search(text) for text in texts)
    except _Dynamic:
        dynamic = True
    except OSError:
        unreadable = True

    text = "\n".join(texts)
    if not dynamic and not unreadable and not find_terms(text):
        return None

    tracker, upstream = _project_config(directory)
    target = target.lower() if target else None
    if target and not _SLUG.match(target):
        steerable = True
    remotes = None if steerable else _remote_slugs(directory)

    if not steerable and not graphql:
        if target:
            if tracker and target == tracker:
                return None
            if upstream and not _same_or_fork(target, upstream):
                return None
        elif remotes:
            is_upstream = bool(upstream) and any(_same_or_fork(s, upstream) for s in remotes)
            tracker_name = tracker.split("/", 1)[1] if tracker else None
            has_tracker = bool(tracker) and any(
                s == tracker or (tracker_name and s.endswith("/" + tracker_name)) for s in remotes
            )
            if has_tracker and not is_upstream:
                return None
            if upstream and not is_upstream:
                return None

    effective = target
    if (
        effective is None
        and remotes
        and not steerable
        and upstream
        and any(_same_or_fork(s, upstream) for s in remotes)
    ):
        effective = upstream
    if unreadable:
        return (
            f"agent-guard[public-surface-scrub]: blocked public-surface command ({label}). "
            "A referenced message file could not be read."
        )
    if dynamic:
        terms = find_terms(getattr(ctx.seg, "command", "") or ctx.raw)
        return _deny(label, terms) if terms else _deny_dynamic(label)
    framework = not graphql and effective == FRAMEWORK_REPO
    terms = find_terms(text, framework_target=framework, framework_words=framework and not steerable)
    return _deny(label, terms) if terms else None
