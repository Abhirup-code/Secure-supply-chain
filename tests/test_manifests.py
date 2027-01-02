"""The manifests and the app have to agree, because they are released separately."""

import re
from pathlib import Path

ROOT = Path(__file__).parent.parent


def test_the_deployment_runs_the_current_release():
    """It stayed on v1.0.0 after API keys arrived in v1.2.0. That version ignores the key settings
    in the same file, so anyone who could reach it could create and delete links."""
    image = re.search(r"image: \S+:v(\S+)", (ROOT / "k8s/app/deployment.yaml").read_text())[1]
    released = re.search(r"^## \[(\d+\.\d+\.\d+)\]", (ROOT / "CHANGELOG.md").read_text(), re.M)[1]
    assert image == released
