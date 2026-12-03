from io import FileIO
from pathlib import Path

import pytest

from ..code.fact_config_audit import AnalysisPlugin

from pydantic import ValidationError

TEST_DATA_DIR = Path(__file__).parent / 'data'
INSECURE_FILE = TEST_DATA_DIR / "insecure.conf"
SECURE_FILE = TEST_DATA_DIR / "secure.conf"
COMMENTED_FILE = TEST_DATA_DIR / "commented.conf"



def test_schema_default():
    result = AnalysisPlugin.Schema()

    assert result.findings == []


def test_schema_valid_findings():
    result = AnalysisPlugin.Schema(
        findings=["PermitRootLogin yes"]
    )

    assert result.findings == ["PermitRootLogin yes"]


def test_schema_invalid_findings():
    with pytest.raises(ValidationError):
        AnalysisPlugin.Schema(findings=123)


def test_schema_independent_instances():
    first = AnalysisPlugin.Schema()
    second = AnalysisPlugin.Schema()

    first.findings.append("PermitRootLogin yes")

    assert second.findings == []



@pytest.mark.AnalysisPluginTestConfig(
    plugin_class=AnalysisPlugin
)
def test_smoke(analysis_plugin, tmp_path):
    empty_file = tmp_path / "empty.conf"
    empty_file.write_bytes(b"")

    with FileIO(empty_file) as file_handle:
        result = analysis_plugin.analyze(
            file_handle, {}, {}
        )

    assert isinstance(result, AnalysisPlugin.Schema)
    assert result.findings == []
    assert analysis_plugin.summarize(result) == []



@pytest.mark.AnalysisPluginTestConfig(plugin_class=AnalysisPlugin)
def test_analyze(analysis_plugin):

    with FileIO(INSECURE_FILE) as file_handle:
        result = analysis_plugin.analyze(file_handle, {}, {})

    summary = analysis_plugin.summarize(result)

    assert result.findings == ["PermitRootLogin yes"]
    assert summary == ["PermitRootLogin yes"]
