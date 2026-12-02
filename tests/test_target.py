import subprocess
import sys
from pathlib import PurePosixPath

import pytest

from context_audit.target import (
    GITHUB_API,
    GITHUB_ARCHIVE,
    SHA,
    Target,
    TargetError,
    check_parts,
    parse_target,
    subpath_text,
)


@pytest.mark.parametrize(
    "url",
    [
        "https://github.com/Owner/Repo",
        "https://github.com/Owner/Repo/",
        "https://github.com/Owner/Repo.git",
        "https://GitHub.COM/Owner/Repo",
    ],
)
def test_accepts_plain_git_suffix_and_slash(url):
    t = parse_target(url, None, None)
    assert t == Target("Owner", "Repo", None, None)
    assert subpath_text(t) == ""


def test_accepts_dotted_repo_ref_and_subpath():
    t = parse_target("https://github.com/a-b/my.repo_x", "v1.2", "skills/one")
    assert (t.owner, t.repo, t.ref) == ("a-b", "my.repo_x", "v1.2")
    assert t.subpath == PurePosixPath("skills/one")
    assert subpath_text(t) == "skills/one"


def test_constants():
    assert SHA.match("0" * 40) and not SHA.match("A" * 40)
    assert GITHUB_API == "https://api.github.com"
    assert GITHUB_ARCHIVE == "https://codeload.github.com"


@pytest.mark.parametrize(
    "url",
    [
        "http://github.com/o/r",
        "ftp://github.com/o/r",
        "github.com/o/r",
        "https://user@github.com/o/r",
        "https://user:pw@github.com/o/r",
        "https://github.com:443/o/r",
        "https://github.com/o/r?x=1",
        "https://github.com/o/r#frag",
        "https://github.com/o/r%2e",
        "https://github.com/o\\r",
        "https://github.com/o/r ",
        "https://github.com/o /r",
        "https://github.com/o/r\n",
        "https://github.com/o/r\x7f",
        "https://github.com/o/ré",
        "https://github.com/o/r/tree/main",
        "https://github.com/o",
        "https://github.com/o/",
        "https://github.com//r",
        "https://github.com/o/r//",
        "https://github.com/-o/r",
        "https://github.com/" + "o" * 40 + "/r",
        "https://github.com/o_x/r",
        "https://github.com/o/" + "r" * 101,
        "https://github.com/o/.",
        "https://github.com/o/..",
        "https://github.com/o/r$",
        "",
    ],
)
def test_rejects_url_forms(url):
    with pytest.raises(TargetError) as e:
        parse_target(url, None, None)
    assert e.value.reason == "bad-url"


@pytest.mark.parametrize(
    "url", ["https://gitlab.com/o/r", "https://api.github.com/o/r", "https://github.com.evil/o/r"]
)
def test_other_host_is_host_not_allowed(url):
    with pytest.raises(TargetError) as e:
        parse_target(url, None, None)
    assert e.value.reason == "host-not-allowed"


GOOD_REFS = ["main", "v1.0.0", "feature/x", "a" * 255, "0" * 40, "a.b-c_d"]
BAD_REFS = [
    "",
    "a" * 256,
    "a b",
    "a\tb",
    "a\x7fb",
    "é",
    *(f"a{c}b" for c in "~^:?*[\\%"),
    "a..b",
    "a//b",
    "a@{b",
    "-a",
    "/a",
    "a/",
    "a.",
    "a.lock",
]


@pytest.mark.parametrize(
    ("ref", "ok"), [(r, True) for r in GOOD_REFS] + [(r, False) for r in BAD_REFS]
)
def test_ref_rules(ref, ok):
    if ok:
        assert parse_target("https://github.com/o/r", ref, None).ref == ref
    else:
        with pytest.raises(TargetError) as e:
            parse_target("https://github.com/o/r", ref, None)
        assert e.value.reason == "bad-ref"


GOOD_SUBPATHS = ["skills/one", "a", "a/b/c", ".hidden/x", "a" * 1024]
BAD_SUBPATHS = [
    "",
    "/abs",
    "a//b",
    "a/",
    "./a",
    "a/./b",
    "../a",
    "a/..",
    "a\\b",
    "a\nb",
    "a\x00b",
    "a" * 1025,
    "é" * 513,
]


@pytest.mark.parametrize(
    ("sub", "ok"), [(s, True) for s in GOOD_SUBPATHS] + [(s, False) for s in BAD_SUBPATHS]
)
def test_subpath_rules(sub, ok):
    if ok:
        t = parse_target("https://github.com/o/r", None, sub)
        assert subpath_text(t) == sub
    else:
        with pytest.raises(TargetError) as e:
            parse_target("https://github.com/o/r", None, sub)
        assert e.value.reason == "bad-subpath"


@pytest.mark.parametrize(
    ("owner", "repo", "ref"),
    [
        ("o", "r", None),
        ("o", "r", "main"),
        ("-o", "r", None),
        ("o", "..", None),
        ("o", "r", "a..b"),
    ],
)
def test_check_parts_agrees_with_parse_target(owner, repo, ref):
    try:
        parse_target(f"https://github.com/{owner}/{repo}", ref, None)
        parsed = None
    except TargetError as e:
        parsed = e.reason
    try:
        check_parts(owner, repo, ref)
        checked = None
    except TargetError as e:
        checked = e.reason
    assert parsed == checked


def test_module_imports_no_network_code():
    code = (
        "import sys, context_audit.target\n"
        "bad = {'socket', 'urllib.request', 'http.client', 'ssl'} & set(sys.modules)\n"
        "print(sorted(bad))\n"
    )
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)
    assert out.stdout.strip() == "[]"


@pytest.mark.parametrize("c", ["\x80", "\x85", "\x9f", "\x00", "\x1f", "\x7f"])
def test_subpath_rejects_every_control_character(c):
    with pytest.raises(TargetError) as e:
        parse_target("https://github.com/o/r", None, f"skills/a{c}b")
    assert e.value.reason == "bad-subpath"


def test_empty_host_is_bad_url():
    with pytest.raises(TargetError) as e:
        parse_target("https:///o/r", None, None)
    assert e.value.reason == "bad-url"


def test_scheme_is_case_insensitive():
    assert parse_target("HTTPS://github.com/o/r", None, None) == Target("o", "r", None, None)


@pytest.mark.parametrize(
    ("url", "repo"),
    [
        ("https://github.com/o/r.git/", "r"),  # one slash, then one .git, removed
        ("https://github.com/o/r.git.git", "r.git"),  # .git removed once only
    ],
)
def test_suffixes_removed_once(url, repo):
    assert parse_target(url, None, None).repo == repo


@pytest.mark.parametrize("url", ["https://github.com/o/r//", "https://github.com/o/r/.git"])
def test_suffixes_not_removed_twice(url):
    with pytest.raises(TargetError) as e:
        parse_target(url, None, None)
    assert e.value.reason == "bad-url"
