from pydantic import BaseModel, Field
from semver import Version

from analysis.plugin.plugin import AnalysisPluginV0

from ..internal.scanner import is_ssh_config


class AnalysisPlugin(AnalysisPluginV0):
    class Schema(BaseModel):
        is_ssh_config: bool = False
        findings: list[str] = Field(default_factory=list, description='Potentially insecure configuration directives.')

    def __init__(self):
        super().__init__(
            metadata=self.MetaData(
                name='fact_config_audit',
                description='Detects potentially insecure configurations.',
                version=Version(0, 1, 0),
                Schema=self.Schema,
            )
        )

    def analyze(
        self,
        file_handle: FileIO,
        virtual_file_path: dict,
        analyses: dict,
    ) -> Schema:

        content = file_handle.read().decode('utf-8', errors='replace')

        findings = []

        for line in content.splitlines():
            line = line.strip()

            if not line or line.startswith('#'):
                continue

            if line.lower().split() == ['permitrootlogin', 'yes']:
                findings.append('PermitRootLogin yes')

        return self.Schema(is_ssh_config=is_ssh_config(virtual_file_path), findings=findings)

    def summarize(self, result: Schema) -> list[str]:
        return sorted(set(result.findings))
