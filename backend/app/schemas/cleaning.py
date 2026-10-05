"""API shapes for the Cleaning Studio. The TypeScript mirror is frontend/src/api/types.ts."""

from typing import Any

from pydantic import BaseModel


class RecipeOut(BaseModel):
    """A preset recipe as the GUI shows it (read-only in hackathon mode)."""

    id: str
    name: str
    kind: str
    recommended: bool
    split: dict[str, Any]
    seed: int
    label_map: dict[str, str] | None = None
    identifier_columns: list[str] | None = None
    timestamp: dict[str, Any] | None = None
    labels: list[str] | None = None


class CleaningRunIn(BaseModel):
    dataset_id: int
    recipe_id: str
