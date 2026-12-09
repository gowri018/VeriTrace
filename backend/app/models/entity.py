import uuid
from datetime import datetime

from sqlalchemy import CheckConstraint, ForeignKey, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base
from app.db_types import UTCDateTime, utcnow
from app.models.constants import ENTITY_TYPES, sql_in


class Entity(Base):
    """
    A distinct forensic entity (user, host, process, file, ip, domain)
    extracted from normalized events within an investigation. This is the
    relational precursor to the future Neo4j knowledge graph.
    """
    __tablename__ = "entities"
    __table_args__ = (
        UniqueConstraint("investigation_id", "entity_type", "name", name="uq_entities_investigation_id_entity_type_name"),
        CheckConstraint(sql_in("entity_type", ENTITY_TYPES), name="entity_type_valid"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    investigation_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True
    )

    entity_type: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(1000), nullable=False)

    first_seen: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    last_seen: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utcnow)

    investigation = relationship("Investigation", back_populates="entities")
