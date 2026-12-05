"""Editorial progress updates stored with their collection and audit history."""
from datetime import date
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator


class ProgressEntry(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    id: str = Field(pattern=r"^[a-zA-Z0-9_-]{1,80}$")
    date: date
    title: str = Field(min_length=1, max_length=140)
    detail: str = Field(min_length=1, max_length=4000)
    status: Literal["completed", "in-progress", "upcoming"] = "completed"
    published: bool = False


class ProgressFeed(BaseModel):
    model_config = ConfigDict(extra="forbid")
    revision: int = Field(ge=0, strict=True)
    entries: list[ProgressEntry] = Field(max_length=200)

    @model_validator(mode="after")
    def unique_entries(self):
        if len({entry.id for entry in self.entries}) != len(self.entries):
            raise ValueError("Each update must have a unique ID")
        return self
