rule SSH_Permit_ROOT_Login
{
    meta:
        description = "Detect explicitly enabled SSH root login"
        finding = "PermitRootLogin yes"

    strings:
        $directive = /(^|\n)[ \t]*PermitRootLogin[ \t]+yes[ \t\r]*(\n|$)/ nocase

    condition:
        $directive
}

rule SSH_Permit_Empty_Passwords
{
    meta:
        description = "Detect explicitly permitted empty SSH passwords"
        finding = "PermitEmptyPasswords yes"

    strings:
        $directive = /(^|\n)[ \t]*PermitEmptyPasswords[ \t]+yes[ \t\r]*(\n|$)/ nocase

    condition:
        $directive
}

rule SSH_Strict_Modes_Disabled
{
    meta:
        description = "Detect explicitly disabled SSH ownership and permission checks"
        finding = "StrictModes no"

    strings:
        $directive = /(^|\n)[ \t]*StrictModes[ \t]+no[ \t\r]*(\n|$)/ nocase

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
