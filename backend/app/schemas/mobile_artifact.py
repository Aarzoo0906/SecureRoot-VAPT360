"""Mobile artifact API shapes (Day 2). Never includes the binary itself."""
import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict


class MobileArtifactResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    project_id: uuid.UUID
    asset_id: uuid.UUID
    uploaded_by_id: uuid.UUID | None
    file_name: str
    platform: str
    size_bytes: int
    sha256: str
    entry_count: int
    uncompressed_bytes: int
    created_at: datetime
