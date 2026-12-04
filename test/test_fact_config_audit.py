from io import FileIO
from pathlib import Path

import pytest

from ..code.fact_config_audit import MAX_FILE_SIZE, AnalysisPlugin, Finding

TEST_DATA_DIR = Path(__file__).parent / 'data'
INSECURE_FILE = TEST_DATA_DIR / 'insecure.conf'
SECURE_FILE = TEST_DATA_DIR / 'secure.conf'
COMMENTED_FILE = TEST_DATA_DIR / 'commented.conf'
ROOT_LOGIN = {
    'rule_id': 'SSH_Permit_ROOT_Login',
    'finding': 'PermitRootLogin yes',
    'severity': 'medium',
    'confidence': 'high',
    'description': 'Root login explicitly permitted',
}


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
        (INSECURE_FILE, [ROOT_LOGIN]),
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

    with FileIO(str(test_file)) as file_handle:
        result = analysis_plugin.analyze(
            file_handle,
            virtual_file_path,
            {},
        )

    assert result.is_ssh_config is True
    assert result.model_dump()['findings'] == expected_findings
    assert analysis_plugin.summarize(result) == [item['finding'] for item in expected_findings]


@pytest.mark.AnalysisPluginTestConfig(plugin_class=AnalysisPlugin)
@pytest.mark.parametrize(
    ('file_size', 'expected_findings'),
    [
        (MAX_FILE_SIZE - 1, [ROOT_LOGIN]),
        (MAX_FILE_SIZE, [ROOT_LOGIN]),
        (MAX_FILE_SIZE + 1, []),
    ],
    ids=['below-limit', 'at-limit', 'above-limit'],
)
def test_analyze_file_size_limit(analysis_plugin, tmp_path, file_size, expected_findings):
    config_file = tmp_path / 'sshd_config'
    config = b'PermitRootLogin yes\n#'
    config_file.write_bytes(config.ljust(file_size, b'x'))

    with FileIO(config_file) as file_handle:
        result = analysis_plugin.analyze(file_handle, {'fw': ['fw|/etc/ssh/sshd_config']}, {})

    assert result.is_ssh_config is True
    assert result.model_dump()['findings'] == expected_findings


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
            Finding(**ROOT_LOGIN),
            'PermitRootLogin yes',
        ],
    )

    assert analysis_plugin.summarize(result) == ['PermitRootLogin yes']
