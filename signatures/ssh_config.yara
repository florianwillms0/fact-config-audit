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
