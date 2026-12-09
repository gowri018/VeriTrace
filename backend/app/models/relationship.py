import uuid
from datetime import datetime

from sqlalchemy import CheckConstraint, ForeignKey, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.orm import relationship as orm_relationship

from app.database import Base
from app.db_types import UTCDateTime, utcnow


class Relationship(Base):
    """A directed edge between two Entities, e.g. (User)-[logged_into]->(Host).
    `source_event_id` links the edge back to the event that evidences it."""
    __tablename__ = "relationships"
    __table_args__ = (
        UniqueConstraint(
            "investigation_id", "source_entity_id", "target_entity_id", "relationship_type",
            name="uq_relationships_edge",
        ),
        CheckConstraint("source_entity_id <> target_entity_id", name="no_self_loop"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    investigation_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True
    )

    source_entity_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("entities.id", ondelete="CASCADE"), nullable=False, index=True
    )
    target_entity_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("entities.id", ondelete="CASCADE"), nullable=False, index=True
    )
    relationship_type: Mapped[str] = mapped_column(String(50), nullable=False)  # logged_into/executed/created/...
    source_event_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("forensic_events.id", ondelete="SET NULL"), nullable=True, index=True
    )
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utcnow)

    investigation = orm_relationship("Investigation", back_populates="relationships")
