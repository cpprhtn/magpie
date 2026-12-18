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

"""release-management key-custody guard (skill-contributed).

The release manager alone handles the signing key and commits KEYS. This
guard refuses, on every harness:

- a gpg call that carries the passphrase (--passphrase,
  --passphrase-file, --passphrase-fd, or $GPG_PASSPHRASE anywhere on
  the line), so gpg prompts on the operator's terminal instead;
- a gpg export of secret keys (--export-secret-*, --export-private-*,
  --secret-keyring, by any unambiguous prefix);
- an argument naming gpg's private key store (private-keys-v1.d,
  secring.gpg) on any inspected command;
- a git add / commit / commit-tree of KEYS, a commit with the
  keys-sync hand-off message, a push of a keys-sync-<hex> branch, and an
  svn / svnmucc write of KEYS: the keys-sync skill hands those to
  the release manager.

It mirrors the Claude Code mod in hooks/keys-sync-guard.ts and
hooks/gpg-passphrase-guard.ts, which only Claude Code loads, so Codex,
Antigravity and every other harness that runs agent-guard get the same verdict.
Discovered by the agent-guard dispatcher; import-free (uses ctx).
"""

import re

TRIGGERS = ["gpg", "gpg2", "git", "svn", "svnmucc"]

_PASSPHRASE_FLAG = re.compile(r"^--passphrase(?:-file|-fd)?(?:=.*)?$")
_PASSPHRASE_ENV = re.compile(r"\$(?:GPG_PASSPHRASE\b|\{GPG_PASSPHRASE\})")
_SECRET_EXPORT = re.compile(r"^--(?:export-secret-|export-private-|secret-keyr)")
_PRIVATE = re.compile(r"(?:^|[\\/])(?:private-keys-v1\.d(?:[\\/]|$)|secring\.gpg$)")
_KEYS = re.compile(r"(?:^|[\\/])KEYS$")
_SVN_WRITE = re.compile(r"^(?:ci|commit|import|put|mv|cp|rm|delete)$")
_GIT_KEYS_WRITE = re.compile(r"^(?:add|commit|commit-tree)$")
_HANDOFF_MESSAGE = re.compile(
    r"^(?:--message=|-m)?(?:Add .+ to KEYS \(fingerprint: |(?:Update|Append to) KEYS$)"
)
_KEYS_BRANCH = re.compile(r"(?:^|:)(?:refs/heads/)?keys-sync-[a-f\d]{16}$", re.IGNORECASE)

PASSPHRASE = (
    "agent-guard[gpg-passphrase]: refusing a gpg command that carries a passphrase "
    "(--passphrase*, $GPG_PASSPHRASE). Let gpg prompt on the terminal; the agent never "
    "handles the signing key."
)
SECRET = (
    "agent-guard[key-custody]: use only the public key from the keyserver. "
    "The release manager keeps the private key."
)
HANDOFF = (
    "agent-guard[key-custody]: show the KEYS change and commands to the "
    "release manager to apply and commit personally."
)


def guard(ctx):
    argv = ctx.argv
    if not argv:
        return None
    tool, args = argv[0], argv[1:]
    if any(_PRIVATE.search(arg) for arg in args):
        return SECRET
    if tool in ("gpg", "gpg2"):
        if any(_PASSPHRASE_FLAG.match(arg) for arg in args) or _PASSPHRASE_ENV.search(
            getattr(ctx.seg, "command", "") or ctx.raw
        ):
            return PASSPHRASE
        if any(_SECRET_EXPORT.match(arg) for arg in args):
            return SECRET
        return None
    keys = any(_KEYS.search(arg) for arg in args)
    if tool in ("svn", "svnmucc"):
        if keys and any(_SVN_WRITE.match(arg) for arg in args):
            return HANDOFF
        return None
    if tool == "git":
        if keys and any(_GIT_KEYS_WRITE.match(arg) for arg in args):
            return HANDOFF
        if "commit" in args and any(_HANDOFF_MESSAGE.match(arg) for arg in args):
            return HANDOFF
        if "push" in args and any(_KEYS_BRANCH.search(arg) for arg in args):
            return HANDOFF
    return None
