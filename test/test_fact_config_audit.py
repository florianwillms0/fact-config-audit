from io import FileIO
from pathlib import Path

import pytest

from ..code.fact_config_audit import AnalysisPlugin

TEST_DATA_DIR = Path(__file__).parent / 'data'
INSECURE_FILE = TEST_DATA_DIR / "insecure.conf"
SECURE_FILE = TEST_DATA_DIR / "secure.conf"
COMMENTED_FILE = TEST_DATA_DIR / "commented.conf"

@pytest.mark.AnalysisPluginTestConfig(plugin_class=AnalysisPlugin)
def test_analyze(analysis_plugin):

    with FileIO(INSECURE_FILE) as file_handle:
        result = analysis_plugin.analyze(file_handle, {}, {})

    summary = analysis_plugin.summarize(result)

    assert result.findings == ["PermitRootLogin yes"]
    assert summary == ["PermitRootLogin yes"]