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

"""release-management promotion guard (skill-contributed).

Only the release manager publishes a release. This guard refuses the
promotion recipes the promote skill hands over (see
release_management/promote/render.py), on every harness:

- svn / svnmucc moving or copying a release candidate (1.2.3-rc1,
  2026-01-31-rc2, -incubating too), or writing under dist/release;
- gh release create without --draft / --prerelease, and
  gh release edit that turns a draft or prerelease into a release;
- aws s3 mv|cp|sync from a candidate or into dist/release (not
  --dryrun);
- atr release finish / announce, and atr vote resolve.

It mirrors the Claude Code mod in hooks/promote-guard.ts, which only
Claude Code loads, so every harness that runs agent-guard gets the same verdict.
Discovered by the agent-guard dispatcher; import-free (uses ctx).
"""

import re

TRIGGERS = ["svn", "svnmucc", "gh", "aws", "atr"]

_RELEASE = re.compile(r"(?:^|/)dist/release(?:/|$)")
_CANDIDATE = re.compile(r"(?:^|/)(?:\d+(?:\.\d+)+|\d{4}-\d{2}-\d{2})(?:-incubating)?-rc\d+(?:/|$)")
_SVN_MOVE = re.compile(r"^(?:mv|move|rename|ren|cp|copy)$")
_SVN_WRITE = re.compile(r"^(?:import|put|mkdir|commit|ci|rm|delete|del)$")
# gh reads a boolean flag's value with Go's strconv.ParseBool.
_DRAFT_ON = re.compile(r"^--(?:draft|prerelease)(?:=(?:true|t|1))?$", re.IGNORECASE)
_DRAFT_OFF = re.compile(r"^--(?:draft|prerelease)=(?:false|f|0)$", re.IGNORECASE)

REASON = (
    "agent-guard[release-promotion]: only the release manager may publish a release. "
    "Show the promotion command for them to run in their own terminal."
)


def _publishes(argv):
    tool, args = argv[0], argv[1:]
    if tool in ("svn", "svnmucc"):
        move = any(_SVN_MOVE.match(arg) for arg in args)
        if move and any(_CANDIDATE.search(arg) for arg in args):
            return True
        return any(_RELEASE.search(arg) for arg in args) and (
            move or any(_SVN_WRITE.match(arg) for arg in args)
        )
    if tool == "gh":
        if "release" not in args:
            return False
        i = args.index("release")
        action = args[i + 1] if i + 1 < len(args) else None
        if action == "create":
            return not any(_DRAFT_ON.match(arg) for arg in args)
        if action == "edit":
            return any(
                _DRAFT_OFF.match(arg)
                or (arg in ("--draft", "--prerelease") and j + 1 < len(args) and args[j + 1] == "false")
                for j, arg in enumerate(args)
            )
        return False
    if tool == "aws":
        if "s3" not in args or "--dryrun" in args:
            return False
        i = args.index("s3")
        if (args[i + 1] if i + 1 < len(args) else "") not in ("mv", "cp", "sync"):
            return False
        targets = [arg for arg in args[i + 2 :] if arg.startswith("s3://")]
        if len(targets) < 2:
            return False
        source, dest = targets[0], targets[1]
        return bool(_CANDIDATE.search(source) or _RELEASE.search(dest))
    # Resolving the vote or announcing is the RM's call too, not just finish.
    return tool == "atr" and args[:2] in (
        ["release", "finish"],
        ["release", "announce"],
        ["vote", "resolve"],
    )


def guard(ctx):
    if ctx.argv and _publishes(ctx.argv):
        return REASON
    return None
