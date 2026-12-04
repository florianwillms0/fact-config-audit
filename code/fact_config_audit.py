from io import FileIO
from os import fstat
from typing import Literal

from pydantic import BaseModel, Field
from semver import Version

from analysis.plugin import AnalysisPluginV0, addons

from ..internal.scanner import is_ssh_config

MAX_FILE_SIZE = 1024 * 1024


class Finding(BaseModel):
    rule_id: str
    finding: str
    severity: Literal['low', 'medium', 'high']
    confidence: Literal['low', 'medium', 'high'] = Field(
        description='Confidence in detecting the directive as written.'
    )
    description: str


class AnalysisPlugin(AnalysisPluginV0):
    class Schema(BaseModel):
        is_ssh_config: bool = False
        findings: list[Finding | str] = Field(
            default_factory=list,
            description='Potentially insecure directives. Previously stored findings may be plain strings.',
        )

    def __init__(self):
        super().__init__(
            metadata=self.MetaData(
                name='fact_config_audit',
                description='Detects potentially insecure configurations.',
                version=Version(0, 2, 0),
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

        if fstat(file_handle.fileno()).st_size > MAX_FILE_SIZE:
            return self.Schema(is_ssh_config=True)

        findings = [
            Finding(rule_id=match.rule, **match.meta)
            for match in self._yara.match(file_handle)
        ]

        return self.Schema(is_ssh_config=True, findings=findings)

    def summarize(self, result: Schema) -> list[str]:
        return sorted({item if isinstance(item, str) else item.finding for item in result.findings})
