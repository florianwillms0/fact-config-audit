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
        ('PasswordAuthentication yes', ['PasswordAuthentication yes']),
        ('  passwordauthentication\tYES # enabled\r\n', ['PasswordAuthentication yes']),
        ('PasswordAuthentication no', []),
        ('# PasswordAuthentication yes', []),
        ('PasswordAuthentication yesterday', []),
        ('PasswordAuthentication', []),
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


@pytest.mark.parametrize(
    ('content', 'expected'),
    [
        ('MACs hmac-md5,hmac-sha2-256', True),
        ('MACs hmac-sha2-256-etm@openssh.com,hmac-sha1', True),
        ('MACs +hmac-md5-96-etm@openssh.com', True),
        ('  macs\t^hmac-sha1-96\r\n', True),
        ('MACs "hmac-sha2-256,hmac-ripemd160@openssh.com" # legacy client', True),
        ('MACs hmac-sha1-etm@openssh.com', True),
        ('MACs umac-64@openssh.com', True),
        ('MACs umac-64-etm@openssh.com', True),
        ('MACs hmac-sha2-512,umac-128-etm@openssh.com', False),
        ('MACs -hmac-md5,hmac-sha1', False),
        ('MACs "-hmac-sha1-96-etm@openssh.com"', False),
        ('  # MACs hmac-md5', False),
        ('MACs hmac-sha2-256 # hmac-sha1', False),
        ('MACs hmac-sha1-extra', False),
    ],
)
def test_weak_configured_macs(yara_rules, content, expected):
    matches = yara_rules.match(data=content.encode('utf-8'))
    findings = [match.meta['finding'] for match in matches]

    assert findings == (['MACs explicitly lists a legacy HMAC or 64-bit UMAC algorithm'] if expected else [])


@pytest.mark.parametrize(
    ('directive', 'finding'),
    [
        ('PermitRootLogin yes', 'PermitRootLogin yes'),
        ('PermitEmptyPasswords yes', 'PermitEmptyPasswords yes'),
        ('StrictModes no', 'StrictModes no'),
        ('PasswordAuthentication yes', 'PasswordAuthentication yes'),
        ('Ciphers aes128-ctr,3des-cbc', 'Ciphers explicitly lists a CBC or RC4 cipher'),
        (
            'KexAlgorithms curve25519-sha256,diffie-hellman-group1-sha1',
            'KexAlgorithms explicitly lists a legacy SHA-1 Diffie-Hellman method',
        ),
        (
            'MACs hmac-sha2-256,hmac-md5',
            'MACs explicitly lists a legacy HMAC or 64-bit UMAC algorithm',
        ),
    ],
)
@pytest.mark.parametrize('ending', ['', '\n', '\r\n'])
def test_inline_comments(yara_rules, directive, finding, ending):
    line = f'{directive} \t# compatibility setting{ending}'

    matches = yara_rules.match(data=line.encode('utf-8'))
    assert [match.meta['finding'] for match in matches] == [finding]
    assert matches[0].meta['severity'] in {'low', 'medium', 'high'}
    assert matches[0].meta['confidence'] == 'high'
    assert matches[0].meta['description']

    assert not yara_rules.match(data=f'  # {line}'.encode('utf-8'))
