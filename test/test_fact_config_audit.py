from io import FileIO
from pathlib import Path

import pytest
from pydantic import ValidationError

from ..code.fact_config_audit import AnalysisPlugin

TEST_DATA_DIR = Path(__file__).parent / 'data'
INSECURE_FILE = TEST_DATA_DIR / 'insecure.conf'
SECURE_FILE = TEST_DATA_DIR / 'secure.conf'
COMMENTED_FILE = TEST_DATA_DIR / 'commented.conf'


def test_schema_default():
    result = AnalysisPlugin.Schema()

    assert result.findings == []


def test_schema_valid_findings():
    result = AnalysisPlugin.Schema(findings=['PermitRootLogin yes'])

    assert result.findings == ['PermitRootLogin yes']


def test_schema_invalid_findings():
    with pytest.raises(ValidationError):
        AnalysisPlugin.Schema(findings=123)


def test_schema_independent_instances():
    first = AnalysisPlugin.Schema()
    second = AnalysisPlugin.Schema()

    first.findings.append('PermitRootLogin yes')

    assert second.findings == []


@pytest.mark.AnalysisPluginTestConfig(plugin_class=AnalysisPlugin)
def test_smoke(analysis_plugin, tmp_path):
    empty_file = tmp_path / 'empty.conf'
    empty_file.write_bytes(b'')

    with FileIO(empty_file) as file_handle:
        result = analysis_plugin.analyze(file_handle, {}, {})

    assert isinstance(result, AnalysisPlugin.Schema)
    assert result.findings == []
    assert analysis_plugin.summarize(result) == []


@pytest.mark.AnalysisPluginTestConfig(plugin_class=AnalysisPlugin)
@pytest.mark.parametrize(
    ('test_file', 'expected_findings'),
    [
        (INSECURE_FILE, ['PermitRootLogin yes']),
        (SECURE_FILE, []),
        (COMMENTED_FILE, []),
    ],
)
def test_analyze(
    analysis_plugin,
    test_file,
    expected_findings,
):
    virtual_file_path = {'fw': ['fw|/etc/ssh/sshd_config']}

    with FileIO(test_file) as file_handle:
        result = analysis_plugin.analyze(
            file_handle,
            virtual_file_path,
            {},
        )

    assert result.is_ssh_config is True
    assert result.findings == expected_findings
    assert analysis_plugin.summarize(result) == expected_findings


@pytest.mark.AnalysisPluginTestConfig(plugin_class=AnalysisPlugin)
def test_ignores_unrelated_file(analysis_plugin):

    virtual_file_path = {'fw': ['fw|/tmp/example.txt']}

    with FileIO(INSECURE_FILE) as file_handle:
        result = analysis_plugin.analyze(
            file_handle,
            virtual_file_path,
            {},
        )

    assert result.is_ssh_config is False
    assert result.findings == []


@pytest.mark.AnalysisPluginTestConfig(plugin_class=AnalysisPlugin)
def test_summarize(analysis_plugin):
    result = AnalysisPlugin.Schema(
        is_ssh_config=True,
        findings=[
            'PermitRootLogin yes',
            'PermitRootLogin yes',
        ],
    )

    assert analysis_plugin.summarize(result) == ['PermitRootLogin yes']
