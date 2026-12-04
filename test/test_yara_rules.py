from pathlib import Path

import pytest
import yara

SIGNATURE_FILE = Path(__file__).resolve().parents[1] / 'signatures' / 'ssh_config.yara'


@pytest.fixture(scope='module')
def yara_rules():
    return yara.compile(filepath=str(SIGNATURE_FILE))


@pytest.mark.parametrize(
    ('content', 'expected'),
    [
        ('PermitRootLogin yes', ['PermitRootLogin yes']),
        ('PermitRootLogin no', []),
        ('# PermitRootLogin yes', []),
        ('  # PermitRootLogin yes', []),
        ('permitrootlogin YES', ['PermitRootLogin yes']),
        ('PermitRootLogin   yes', ['PermitRootLogin yes']),
        ('PermitRootLogin\tyes', ['PermitRootLogin yes']),
        ('PermitRootLogin yesterday', []),
        ('PermitRootLogin', []),
        ('', []),
        (
            '# SSH configuration\nPermitRootLogin yes\n',
            ['PermitRootLogin yes'],
        ),
        ('PermitEmptyPasswords yes', ['PermitEmptyPasswords yes']),
        ('PermitEmptyPasswords no', []),
        ('# PermitEmptyPasswords yes', []),
        ('  # PermitEmptyPasswords yes', []),
        ('permitemptypasswords YES', ['PermitEmptyPasswords yes']),
        ('PermitEmptyPasswords   yes', ['PermitEmptyPasswords yes']),
        ('PermitEmptyPasswords\tyes', ['PermitEmptyPasswords yes']),
        ('PermitEmptyPasswords yesterday', []),
        ('PermitEmptyPasswords', []),
        (
            '# SSH configuration\nPermitEmptyPasswords yes\nPermitRootLogin yes\n',
            ['PermitEmptyPasswords yes', 'PermitRootLogin yes'],
        ),
        ('StrictModes no', ['StrictModes no']),
        ('StrictModes yes', []),
        ('# StrictModes no', []),
        ('  # StrictModes no', []),
        ('strictmodes NO', ['StrictModes no']),
        ('  StrictModes   no', ['StrictModes no']),
        ('StrictModes\tno', ['StrictModes no']),
        ('StrictModes none', []),
        ('StrictModes', []),
        (
            '# SSH configuration\nStrictModes no\nPermitRootLogin yes\n',
            ['PermitRootLogin yes', 'StrictModes no'],
        ),
    ],
)
def test_yara_rules(yara_rules, content, expected):
    matches = yara_rules.match(data=content.encode('utf-8'))

    findings = sorted({match.meta['finding'] for match in matches})

    assert findings == expected


@pytest.mark.parametrize(
    ('content', 'expected'),
    [
        ('Ciphers 3des-cbc,aes128-ctr', True),
        ('Ciphers aes128-ctr,aes192-cbc,aes256-ctr', True),
        ('Ciphers aes128-ctr,arcfour256', True),
        ('Ciphers +3des-cbc', True),
        ('  ciphers\t^aes128-cbc\r\n', True),
        ('Ciphers "aes128-ctr,aes256-cbc" # legacy client', True),
        ('Ciphers aes128-ctr,aes256-ctr', False),
        ('Ciphers -3des-cbc,aes128-cbc', False),
        ('Ciphers "-arcfour,arcfour256"', False),
        ('  # Ciphers aes128-cbc', False),
        ('Ciphers aes128-ctr # aes128-cbc', False),
        ('Ciphers aes128-cbc-extra', False),
        ('Ciphers custom-aes128-cbc', False),
        ('# Ciphers\naes128-cbc', False),
    ],
)
def test_weak_configured_ciphers(yara_rules, content, expected):
    matches = yara_rules.match(data=content.encode('utf-8'))
    findings = [match.meta['finding'] for match in matches]

    assert findings == (['Ciphers explicitly lists a CBC or RC4 cipher'] if expected else [])


@pytest.mark.parametrize(
    ('content', 'expected'),
    [
        ('KexAlgorithms diffie-hellman-group1-sha1,curve25519-sha256', True),
        ('KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1', True),
        ('KexAlgorithms +diffie-hellman-group-exchange-sha1', True),
        ('  kexalgorithms\t^diffie-hellman-group1-sha1\r\n', True),
        ('KexAlgorithms "curve25519-sha256@libssh.org,diffie-hellman-group14-sha1"', True),
        ('KexAlgorithms diffie-hellman-group14-sha256,diffie-hellman-group-exchange-sha256', False),
        ('KexAlgorithms -diffie-hellman-group1-sha1,diffie-hellman-group14-sha1', False),
        ('KexAlgorithms "-diffie-hellman-group-exchange-sha1"', False),
        ('  # KexAlgorithms diffie-hellman-group1-sha1', False),
        ('KexAlgorithms curve25519-sha256 # diffie-hellman-group1-sha1', False),
        ('KexAlgorithms diffie-hellman-group1-sha1-extra', False),
    ],
)
def test_weak_configured_key_exchange(yara_rules, content, expected):
    matches = yara_rules.match(data=content.encode('utf-8'))
    findings = [match.meta['finding'] for match in matches]

    assert findings == (
        ['KexAlgorithms explicitly lists a legacy SHA-1 Diffie-Hellman method'] if expected else []
    )
