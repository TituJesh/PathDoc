"""Small, explicit CLI configuration; no configuration files or persistence."""

import os

from pydantic import BaseModel, ConfigDict, Field


class Settings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    timeout: float = Field(default=5.0, gt=0, le=30, allow_inf_nan=False)
    max_redirects: int = Field(default=3, ge=0, le=5)


def settings(timeout: float | None, max_redirects: int | None) -> Settings:
    """CLI options override environment variables, which override defaults."""
    values = {}
    for name, option, env in (("timeout", timeout, "PATHDOCTOR_TIMEOUT"), ("max_redirects", max_redirects, "PATHDOCTOR_MAX_REDIRECTS")):
        value = option if option is not None else os.environ.get(env)
        if value is not None:
            values[name] = value
    return Settings.model_validate(values)
