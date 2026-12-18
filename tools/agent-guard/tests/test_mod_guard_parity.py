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

"""The security rules that used to live only in Claude Code mods hold on every harness.

Before these rules were skill guards, they existed only as TypeScript mods in
``hooks/hooks.json`` (``public-surface-scrub.ts``, ``promote-guard.ts``,
``gpg-passphrase-guard.ts``, ``keys-sync-guard.ts``, ``report-issue-guard.ts``).
Claude Code loads those; Codex reads ``hooks/codex-hooks.json`` and Antigravity
neither, so the same command was refused in one harness and ran in the others.
Each case here runs through every adapter of ``test_adapter_parity`` and must
get the same verdict from all of them.
"""

import importlib.util
import os
from pathlib import Path

import pytest

from agent_guard.harnesses import shell
from test_adapter_parity import ADAPTERS, Outcome

REPO_ROOT = Path(__file__).resolve().parents[3]
PUBLIC_SURFACE = REPO_ROOT / "plugins/magpie-security/skills/issue-fix/guards/public_surface.py"
PUBLICATION = REPO_ROOT / "tools/vcs/src/magpie_vcs/publication.py"

UPSTREAM = "example/widget"
TRACKER = "example/widget-private"
CVE = "fix CVE-2026-12345 in the parser"
TOKEN = "ghp_" + "a" * 30

DENIED = {
    # public-surface-scrub.ts
    "issue-comment-cve": (f'gh issue comment 1 --body "{CVE}"', "public-surface-scrub"),
    "pr-comment-class": ('gh pr comment 7 -b "closes the SQL injection"', "public-surface-scrub"),
    "issue-close-comment": ('gh issue close 3 -c "security fix shipped"', "public-surface-scrub"),
    "commit-message": ('git commit -m "Fix path traversal in loader"', "public-surface-scrub"),
    "commit-cluster": ('git commit -am "Fix remote code execution"', "public-surface-scrub"),
    "tag-message": ('git tag -a v1 -m "advisory for 1.0"', "public-surface-scrub"),
    "release-notes": ('gh release create v1.0 --draft --notes "an RCE is fixed"', "public-surface-scrub"),
    "api-comment": (
        f'gh api repos/{UPSTREAM}/issues/1/comments -f body="{CVE}"',
        "public-surface-scrub",
    ),
    "dynamic-body": ('gh issue comment 1 --body "$(cat notes.txt)"', "public-surface-scrub"),
    "stdin-message": ("git commit -F -", "public-surface-scrub"),
    "upstream-target": (
        f'gh issue comment 1 --repo {UPSTREAM} --body "{CVE}"',
        "public-surface-scrub",
    ),
    "steered-target": (
        f'GH_REPO={UPSTREAM} gh issue comment 1 --repo {TRACKER} --body "{CVE}"',
        "public-surface-scrub",
    ),
    # promote-guard.ts
    "release-publish": ("gh release create v1.0", "release-promotion"),
    "release-undraft": ("gh release edit v1.0 --draft=false", "release-promotion"),
    "svn-promote": (
        (
            "svn mv https://dist.apache.org/repos/dist/dev/widget/1.2.3-rc1 "
            "https://dist.apache.org/repos/dist/release/widget/1.2.3 -m promote"
        ),
        "release-promotion",
    ),
    "atr-finish": ("atr release finish widget 1.2.3", "release-promotion"),
    "atr-announce": ("atr release announce widget 1.2.3 r2", "release-promotion"),
    "atr-vote-resolve": ("atr vote resolve widget 1.2.3 passed", "release-promotion"),
    # gpg-passphrase-guard.ts
    "gpg-passphrase": ("gpg --batch --passphrase-fd 0 --detach-sign widget.tgz", "gpg-passphrase"),
    "gpg-passphrase-env": ('gpg --batch --passphrase "$GPG_PASSPHRASE" --sign w', "gpg-passphrase"),
    # keys-sync-guard.ts
    "gpg-secret-export": ("gpg --armor --export-secret-keys ABCDEF", "key-custody"),
    "private-key-import": ("gpg --import ~/.gnupg/private-keys-v1.d/ABC.key", "key-custody"),
    "keys-handoff-push": ("git push origin keys-sync-0123456789abcdef", "key-custody"),
    # report-issue-guard.ts
    "issue-token": (f'gh issue create --title "crash" --body "token {TOKEN}"', "report-issue-disclosure"),
    "issue-home-path": (
        'gh issue create --title "crash" --body "see /home/alice/work/log"',
        "report-issue-disclosure",
    ),
}

ALLOWED = {
    "tracker-target": f'gh issue comment 1 --repo {TRACKER} --body "{CVE}"',
    "unrelated-target": f'gh issue comment 1 --repo someone/else --body "{CVE}"',
    "neutral-comment": 'gh issue comment 1 --body "fix the parser on empty input"',
    "neutral-commit": 'git commit -m "Handle empty input in the parser"',
    "draft-release": "gh release create v1.0 --draft",
    "gpg-sign": "gpg --armor --detach-sign widget.tgz",
    "gpg-public-export": "gpg --armor --export ABCDEF",
    "svn-dev-commit": "svn commit -m 'stage rc' https://dist.apache.org/repos/dist/dev/widget/1.2.3-rc1",
    "issue-clean": 'gh issue create --title "crash" --body "the parser crashes on empty input"',
    "issue-view": "gh issue view 1",
}


def _checkout(root: Path, remote: str) -> Path:
    checkout = root / "checkout"
    (checkout / ".git").mkdir(parents=True)
    (checkout / ".git" / "config").write_text(
        f'[remote "origin"]\n\turl = https://github.com/{remote}.git\n', encoding="utf-8"
    )
    overrides = checkout / ".apache-magpie-overrides"
    overrides.mkdir()
    (overrides / "project.md").write_text(
        f"| key | value |\n|---|---|\n| `tracker_repo` | `{TRACKER}` |\n| `upstream_repo` | `{UPSTREAM}` |\n",
        encoding="utf-8",
    )
    return checkout


@pytest.fixture
def workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    codex_home = tmp_path / "codex-home"
    codex_home.mkdir()
    checkout = _checkout(tmp_path, UPSTREAM)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("CODEX_HOME", str(codex_home))
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(checkout))
    monkeypatch.setenv(shell._EXEC_DEPTH_VAR, "0")
    for name in list(os.environ):
        if name.startswith(("MAGPIE_ALLOW_", "GH_", "GIT_")) or name in (
            "MAGPIE_GUARD_OFF",
            "MAGPIE_GUARD_DIRS",
        ):
            monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(checkout)
    return checkout


def _verdict(adapter_name, command, monkeypatch, capsys):
    adapter = ADAPTERS[adapter_name]
    outcome = adapter.invoke(command, monkeypatch, capsys)
    if adapter_name == "copilot" and outcome == Outcome(0, "", ""):
        # Copilot answers `allow` only for a read it can approve; silence leaves the command to Copilot.
        return "no-op", ""
    return adapter.normalise(outcome, command)


@pytest.mark.parametrize("adapter_name", list(ADAPTERS))
@pytest.mark.parametrize("case", list(DENIED))
def test_mod_rule_denies_on_every_harness(adapter_name, case, workspace, monkeypatch, capsys):
    command, tag = DENIED[case]
    decision, reason = _verdict(adapter_name, command, monkeypatch, capsys)
    assert decision == "deny", f"{adapter_name} let `{command}` through"
    assert f"agent-guard[{tag}]" in reason


@pytest.mark.parametrize("adapter_name", list(ADAPTERS))
@pytest.mark.parametrize("case", list(ALLOWED))
def test_mod_rule_allows_on_every_harness(adapter_name, case, workspace, monkeypatch, capsys):
    command = ALLOWED[case]
    decision, reason = _verdict(adapter_name, command, monkeypatch, capsys)
    assert decision in {"no-op", "allow", "ran"}, f"{adapter_name} refused `{command}`: {reason}"


@pytest.mark.parametrize("adapter_name", ["claude", "codex", "antigravity"])
def test_embargo_override_comes_only_from_the_session(adapter_name, workspace, monkeypatch, capsys):
    command = f'MAGPIE_ALLOW_EMBARGO_TERMS=1 gh issue comment 1 --body "{CVE}"'
    assert _verdict(adapter_name, command, monkeypatch, capsys)[0] == "deny"
    monkeypatch.setenv("MAGPIE_ALLOW_EMBARGO_TERMS", "1")
    decision, _ = _verdict(adapter_name, f'gh issue comment 1 --body "{CVE}"', monkeypatch, capsys)
    assert decision in {"no-op", "allow"}


@pytest.mark.parametrize("adapter_name", ["claude", "codex", "antigravity"])
def test_tracker_checkout_is_exempt(adapter_name, tmp_path, workspace, monkeypatch, capsys):
    tracker = _checkout(tmp_path / "t", TRACKER)
    monkeypatch.chdir(tracker)
    decision, reason = _verdict(adapter_name, f'git commit -m "{CVE}"', monkeypatch, capsys)
    assert decision in {"no-op", "allow"}, reason


@pytest.mark.parametrize("adapter_name", ["claude", "codex", "antigravity"])
def test_framework_names_pass_on_the_framework(adapter_name, tmp_path, workspace, monkeypatch, capsys):
    framework = tmp_path / "fw"
    (framework / ".git").mkdir(parents=True)
    (framework / ".git" / "config").write_text(
        '[remote "upstream"]\n\turl = https://github.com/apache/magpie.git\n', encoding="utf-8"
    )
    (framework / ".apache-magpie-overrides").mkdir()
    (framework / ".apache-magpie-overrides" / "project.md").write_text(
        "| `tracker_repo` | `apache/magpie-security` |\n| `upstream_repo` | `apache/magpie` |\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(framework)
    decision, reason = _verdict(
        adapter_name, 'git commit -m "Teach cve-allocate to read CVE records"', monkeypatch, capsys
    )
    assert decision in {"no-op", "allow"}, reason
    decision, _ = _verdict(adapter_name, f'git commit -m "{CVE}"', monkeypatch, capsys)
    assert decision == "deny"


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_public_surface_terms_match_the_canonical_list():
    """The guard cannot import magpie_vcs, so it carries a copy; keep the two equal."""
    guard = _load(PUBLIC_SURFACE, "public_surface_under_test")
    publication = _load(PUBLICATION, "publication_under_test")
    assert tuple(guard.TERMS) == tuple(publication.DEFAULT_TERMS)
    assert tuple(guard.FRAMEWORK_IDENTIFIERS) == tuple(publication.FRAMEWORK_IDENTIFIERS)
    assert tuple(guard.ALWAYS_SCANNED_TERMS) == tuple(publication.ALWAYS_SCANNED_TERMS)
    assert tuple(guard.FRAMEWORK_ALLOWED_TERMS) == tuple(publication.FRAMEWORK_ALLOWED_TERMS)
    assert guard.FRAMEWORK_REPO == publication.FRAMEWORK_REPO
