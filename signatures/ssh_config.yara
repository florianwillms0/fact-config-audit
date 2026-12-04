rule SSH_Permit_ROOT_Login
{
    meta:
        description = "Detect explicitly enabled SSH root login"
        finding = "PermitRootLogin yes"

    strings:
        $directive = /(^|\n)[ \t]*PermitRootLogin[ \t]+yes[ \t]*(#[^\r\n]*)?\r?(\n|$)/ nocase

    condition:
        $directive
}

rule SSH_Permit_Empty_Passwords
{
    meta:
        description = "Detect explicitly permitted empty SSH passwords"
        finding = "PermitEmptyPasswords yes"

    strings:
        $directive = /(^|\n)[ \t]*PermitEmptyPasswords[ \t]+yes[ \t]*(#[^\r\n]*)?\r?(\n|$)/ nocase

    condition:
        $directive
}

rule SSH_Strict_Modes_Disabled
{
    meta:
        description = "Detect explicitly disabled SSH ownership and permission checks"
        finding = "StrictModes no"

    strings:
        $directive = /(^|\n)[ \t]*StrictModes[ \t]+no[ \t]*(#[^\r\n]*)?\r?(\n|$)/ nocase

    condition:
        $directive
}

rule SSH_Weak_Configured_Ciphers
{
    meta:
        description = "Detect CBC or RC4 ciphers explicitly listed in an SSH server configuration"
        finding = "Ciphers explicitly lists a CBC or RC4 cipher"

    strings:
        $directive = /(^|\n)[ \t]*Ciphers[ \t]+["]?[+^]?([a-z0-9][a-z0-9@._-]*,)*((3des|aes128|aes192|aes256|blowfish|cast128)-cbc|rijndael-cbc@lysator\.liu\.se|arcfour(128|256)?)([, \t\r"#]|\n|$)/ nocase

    condition:
        $directive
}

rule SSH_Weak_Configured_Key_Exchange
{
    meta:
        description = "Detect legacy SHA-1 Diffie-Hellman methods explicitly listed in an SSH server configuration"
        finding = "KexAlgorithms explicitly lists a legacy SHA-1 Diffie-Hellman method"

    strings:
        $directive = /(^|\n)[ \t]*KexAlgorithms[ \t]+["]?[+^]?([a-z0-9][a-z0-9@._-]*,)*diffie-hellman-group(1|14|-exchange)-sha1([, \t\r"#]|\n|$)/ nocase

    condition:
        $directive
}

rule SSH_Weak_Configured_MACs
{
    meta:
        description = "Detect legacy HMAC or 64-bit UMAC algorithms explicitly listed in an SSH server configuration"
        finding = "MACs explicitly lists a legacy HMAC or 64-bit UMAC algorithm"

    strings:
        $directive = /(^|\n)[ \t]*MACs[ \t]+["]?[+^]?([a-z0-9][a-z0-9@._-]*,)*(hmac-(md5|sha1)(-96)?(-etm@openssh\.com)?|hmac-ripemd160((-etm)?@openssh\.com)?|umac-64(-etm)?@openssh\.com)([, \t\r"#]|\n|$)/ nocase

    condition:
        $directive
}

rule SSH_Password_Authentication_Enabled
{
    meta:
        description = "Detect explicitly enabled SSH password authentication"
        finding = "PasswordAuthentication yes"

    strings:
        $directive = /(^|\n)[ \t]*PasswordAuthentication[ \t]+yes[ \t]*(#[^\r\n]*)?\r?(\n|$)/ nocase

    condition:
        $directive
}
