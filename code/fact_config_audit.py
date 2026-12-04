from pydantic import BaseModel, Field
from semver import Version

from analysis.plugin import AnalysisPluginV0, addons

from ..internal.scanner import is_ssh_config

MAX_FILE_SIZE = 1024 * 1024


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
        self._yara = addons.Yara(plugin=self)

    def analyze(
        self,
        file_handle: FileIO,
        virtual_file_path: dict,
        analyses: dict,
    ) -> Schema:

        if not is_ssh_config(virtual_file_path):
            return self.Schema()

        data = file_handle.read(MAX_FILE_SIZE + 1)

        if len(data) > MAX_FILE_SIZE:
            return self.Schema(is_ssh_config=True)

        file_handle.seek(0)

        findings = [match.meta['finding'] for match in self._yara.match(file_handle)]

        return self.Schema(is_ssh_config=True, findings=findings)

    def summarize(self, result: Schema) -> list[str]:
        return sorted(set(result.findings))
