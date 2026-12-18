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

"""report-framework-issue disclosure guard (skill-contributed).

``gh issue create`` publishes a title and body that anyone can read. This guard
refuses one that still carries what the skill's Step 2 redacts: a CVE id, a
token or credential, a private endpoint, or an absolute home path. The matched
text is never echoed back, only its kind.

It mirrors the Claude Code mod in ``hooks/report-issue-guard.ts``, which only
Claude Code loads, so Codex, Antigravity and every other harness that runs
agent-guard give the same verdict. ``MAGPIE_ALLOW_PUBLIC_SCRUB=1`` on the
command, or in the hook's environment, allows a body that is safe to publish.
A ``--body-file`` that cannot be read is let through, as the mod does.
Discovered by the agent-guard dispatcher; import-free (uses ``ctx``).
"""

import os
import re

TRIGGERS = ["gh"]

_CHECKS = (
    ("a CVE id", re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)),
    ("a GitHub token", re.compile(r"\bgh[ps]_[A-Za-z0-9]{20,}\b")),
    ("an API key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("a Slack token", re.compile(r"\bxox[bp]-[A-Za-z0-9-]{10,}\b")),
    (
        "a credential assignment",
        re.compile(r"\b[A-Z0-9_]*(?:API_KEY|TOKEN|SECRET)\s*=\s*['\"]?[A-Za-z0-9_-]{8,}"),
    ),
    ("a bearer token", re.compile(r"\bAuthorization:\s*Bearer\s+\S+", re.IGNORECASE)),
    (
        "a private endpoint",
        re.compile(
            r"\bhttps?://(?:localhost|127\.0\.0\.1|10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
            r"|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b",
            re.IGNORECASE,
        ),
    ),
    ("an absolute home path", re.compile(r"(?:^|[\s\"'`=])/(?:Users|home)/[^\s\"'`]+")),
    ("an absolute Windows home path", re.compile(r"\b[A-Za-z]:\\Users\\[^\s\"'`]+")),
)
# The three secret kinds and the two path kinds are reported once each.
_KIND = {
    "a GitHub token": "secret",
    "an API key": "secret",
    "a Slack token": "secret",
    "a credential assignment": "secret",
    "a bearer token": "secret",
    "an absolute home path": "path",
    "an absolute Windows home path": "path",
}


def _findings(text):
    seen, found = set(), []
    for label, pattern in _CHECKS:
        kind = _KIND.get(label, label)
        if kind not in seen and pattern.search(text):
            seen.add(kind)
            found.append(label)
    return found


def guard(ctx):
    if ctx.gh_subcommand() != ("issue", "create"):
        return None
    if ctx.override("MAGPIE_ALLOW_PUBLIC_SCRUB"):
        return None
    parts = [ctx.opt("-t", "--title") or "", ctx.opt("-b", "--body") or ""]
    path = ctx.opt("-F", "--body-file")
    if path and path != "-":
        if ctx.cwd and not os.path.isabs(path):
            path = os.path.join(ctx.cwd, path)
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                parts.append(fh.read())
        except OSError:
            return None
    found = _findings("\n".join(parts))
    if not found:
        return None
    return (
        "agent-guard[report-issue-disclosure]: refusing gh issue create: the title or body "
        f"still contains {', '.join(found)}. Redact it per report-framework-issue Step 2, "
        "or prefix the command with MAGPIE_ALLOW_PUBLIC_SCRUB=1 when the content is safe to publish."
    )
