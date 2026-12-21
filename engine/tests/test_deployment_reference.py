"""Keep deployment settings discoverable as flags and chart values evolve."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / "docs"


def test_deployment_reference_covers_runtime_variables():
    text = (DOCS / "configuration.md").read_text()
    inputs = [
        *list((ROOT / "engine/src").rglob("*.py")),
        *(
            p
            for p in (ROOT / "collector").rglob("*.go")
            if not p.name.endswith("_test.go")
        ),
        ROOT / "sandbox/demo/mira.py",
        ROOT / "deploy/compose.yaml",
    ]
    variables = set()
    for source in inputs:
        variables.update(re.findall(r"\bODDLEAF_[A-Z0-9_]+\b", source.read_text()))
    documented = set(re.findall(r"`(ODDLEAF_[A-Z0-9_]+)`", text))
    assert not variables - documented
    config = (ROOT / "collector/internal/identity/config.go").read_text()
    yaml_keys = set(re.findall(r'yaml:"([A-Za-z]+)', config))
    assert all(re.search(rf"\b{key}\b", text) for key in yaml_keys)


def test_helm_values_documented():
    guide = (DOCS / "helm.md").read_text()
    group = ""
    for line in (ROOT / "deploy/helm/oddleaf/values.yaml").read_text().splitlines():
        key, sep, value = line.partition(":")
        if not sep or line.startswith("#"):
            continue
        if not value.strip():
            group = key
            continue
        name = group + "." + key.strip() if key.startswith(" ") else key
        assert f"`{name}`" in guide


def test_user_guide_links():
    for file in [ROOT / "README.md", *DOCS.glob("*.md")]:
        for url in re.findall(r"\]\(([^ )]+)\)", file.read_text()):
            if "://" in url or url.startswith("#"):
                continue
            assert (file.parent / url.split("#")[0]).exists(), (file.name, url)
