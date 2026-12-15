"""Validated inputs for optional, read-only AWS investigations."""

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class AWSRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    operation: Literal["inspect", "diagnose_rds"]
    region: str | None = Field(default=None, max_length=63)
    instance_id: str | None = None
    db_identifier: str | None = None
    timeout: float = Field(default=30, gt=0, le=30, allow_inf_nan=False)
    probe_from_current_host: bool = False

    @field_validator("region")
    @classmethod
    def valid_region(cls, value):
        if value is not None and not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", value):
            raise ValueError("invalid AWS region")
        return value

    @field_validator("instance_id")
    @classmethod
    def valid_instance(cls, value):
        if value is not None and not re.fullmatch(r"i-(?:[a-f0-9]{8}|[a-f0-9]{17})", value):
            raise ValueError("invalid EC2 instance ID")
        return value

    @field_validator("db_identifier")
    @classmethod
    def valid_db(cls, value):
        if value is not None and (not re.fullmatch(r"[A-Za-z][A-Za-z0-9-]{0,62}", value) or value.endswith("-") or "--" in value):
            raise ValueError("invalid RDS DB instance identifier")
        return value

    @model_validator(mode="after")
    def valid_operation(self):
        if self.operation == "diagnose_rds" and (not self.instance_id or not self.db_identifier):
            raise ValueError("EC2 instance ID and RDS DB identifier are required")
        if self.operation == "inspect" and (self.instance_id or self.db_identifier or self.probe_from_current_host):
            raise ValueError("identity inspection does not accept resource or probe options")
        return self
