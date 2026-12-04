import pytest

from ..internal.scanner import is_ssh_config


@pytest.mark.parametrize(
    ('virtual_file_path', 'expected'),
    [
        (
            {'fw': ['fw|/etc/ssh/sshd_config']},
            True,
        ),
        (
            {'fw': ['fw|container|/etc/ssh/sshd_config']},
            True,
        ),
        (
            {'fw': ['fw|/etc/ssh/ssh_config']},
            False,
        ),
        (
            {'fw': ['fw|/etc/passwd']},
            False,
        ),
        (
            {'fw': ['fw|/etc/ssh/sshd_config.bak']},
            False,
        ),
        (
            {
                'fw': [
                    'fw|/tmp/example.txt',
                    'fw|/etc/ssh/sshd_config',
                ]
            },
            True,
        ),
        ({}, False),
    ],
)
def test_is_ssh_config(virtual_file_path, expected):
    assert is_ssh_config(virtual_file_path) == expected
