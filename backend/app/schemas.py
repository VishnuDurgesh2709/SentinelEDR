from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Registration(StrictModel):
    hostname: str = Field(min_length=1, max_length=255)
    operating_system: str = Field(min_length=1, max_length=100)
    architecture: str = Field(min_length=1, max_length=50)
    agent_version: str = Field(min_length=1, max_length=50)


class ProcessIn(StrictModel):
    id: str = Field(pattern=r"^[a-f0-9]{32}$")
    endpoint_id: str
    timestamp: datetime
    event_type: Literal["PROCESS_START", "PROCESS_EXIT"]
    collection_source: Literal["proc_connector"]
    boot_id: str | None = None
    pid: int = Field(ge=0)
    ppid: int | None = Field(default=None, ge=0)
    process_start_ticks: int | None = Field(default=None, ge=0)
    parent_start_ticks: int | None = Field(default=None, ge=0)
    uid: int | None = Field(default=None, ge=0)
    gid: int | None = Field(default=None, ge=0)
    executable: str | None = Field(default=None, max_length=4096)
    command_line: list[str] | None = None
    process_name: str | None = None
    parent_executable: str | None = None
    exit_code: int | None = None


class BatchIn(StrictModel):
    events: list[ProcessIn] = Field(min_length=1, max_length=1000)


class RuleCreate(StrictModel):
    id: str = Field(pattern=r"^EDR-[A-Za-z0-9_-]{1,40}$")
    name: str = Field(min_length=1, max_length=255)
    description: str = Field(min_length=1)
    severity: Literal["low", "medium", "high", "critical"]
    enabled: bool = True
    event_types: list[Literal["PROCESS_START", "PROCESS_EXIT"]] = Field(min_length=1)
    executable_prefixes: list[str] = Field(min_length=1)
    mitre_techniques: list[str] = []


class RulePatch(StrictModel):
    enabled: bool


class AlertPatch(StrictModel):
    status: Literal["open", "investigating", "resolved", "false_positive"] | None = None
    notes: str | None = Field(default=None, max_length=4000)
