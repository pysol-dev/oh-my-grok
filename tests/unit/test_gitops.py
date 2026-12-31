"""Git helper: isolated commits must not depend on a signing agent."""
from pathlib import Path

from oh_my_grok import gitops


def test_commit_succeeds_when_global_gpgsign_has_no_agent(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    (home / ".gitconfig").write_text("[commit]\n\tgpgsign = true\n[gpg]\n\tformat = ssh\n[user]\n\tname = t\n\temail = t@t\n")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("SSH_AUTH_SOCK", raising=False)
    monkeypatch.setenv("GIT_AUTHOR_NAME", "t")
    monkeypatch.setenv("GIT_AUTHOR_EMAIL", "t@t")
    monkeypatch.setenv("GIT_COMMITTER_NAME", "t")
    monkeypatch.setenv("GIT_COMMITTER_EMAIL", "t@t")
    repo = tmp_path / "repo"
    repo.mkdir()
    gitops.git(["init", "-q", "-b", "main"], repo)
    (repo / "f.txt").write_text("x\n")
    gitops.git(["add", "f.txt"], repo)
    gitops.git(["commit", "-q", "-m", "unsigned"], repo)
    assert gitops.head(repo)
    assert Path(repo / "f.txt").read_text() == "x\n"
