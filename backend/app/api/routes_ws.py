"""Ticket-authenticated WebSocket replay of persisted incident timeline events."""

from __future__ import annotations

from contextlib import suppress
from typing import Annotated

from fastapi import APIRouter, Depends, Query, WebSocket, WebSocketDisconnect
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_db
from app.models import Incident, TimelineEvent
from app.schemas import TimelineEventOut
from app.security import get_ws_ticket_store
from app.settings import Settings

router = APIRouter(tags=["websocket"])

DbSession = Annotated[AsyncSession, Depends(get_db)]


async def _send_json(websocket: WebSocket, payload: dict[str, object]) -> bool:
    try:
        await websocket.send_json(payload)
        return True
    except (WebSocketDisconnect, RuntimeError):
        return False


async def _safe_close(websocket: WebSocket, code: int) -> None:
    with suppress(WebSocketDisconnect, RuntimeError):
        await websocket.close(code=code)


@router.websocket("/ws/incidents/replay")
async def replay_incident_timeline(
    websocket: WebSocket,
    db: DbSession,
    ticket: Annotated[str | None, Query()] = None,
) -> None:
    """Consume a single-use ticket and stream persisted ``timeline_events``.

    Invalid, expired or already-used tickets receive an explicit ``error`` frame
    and a policy-violation close (1008); no incident data is ever streamed.
    """

    await websocket.accept()
    settings = getattr(websocket.app.state, "settings", None)
    store = get_ws_ticket_store(settings if isinstance(settings, Settings) else None)
    claims = await store.consume(ticket or "")
    if claims is None:
        await _send_json(
            websocket,
            {
                "type": "error",
                "code": "invalid_ticket",
                "message": "WebSocket ticket is invalid, expired, or already used",
            },
        )
        await _safe_close(websocket, 1008)
        return

    incident = (
        await db.execute(
            select(Incident).where(
                Incident.id == claims.incident_id,
                Incident.org_id == claims.org_id,
            )
        )
    ).scalar_one_or_none()
    if incident is None:
        await _send_json(
            websocket,
            {
                "type": "error",
                "code": "incident_not_found",
                "message": "Incident not found for this ticket",
            },
        )
        await _safe_close(websocket, 1008)
        return

    events = (
        (
            await db.execute(
                select(TimelineEvent)
                .where(TimelineEvent.incident_id == incident.id)
                .order_by(TimelineEvent.created_at.asc(), TimelineEvent.id.asc())
            )
        )
        .scalars()
        .all()
    )

    for event in events:
        serialized = TimelineEventOut.model_validate(event).model_dump(mode="json")
        delivered = await _send_json(websocket, {"type": "timeline_event", "event": serialized})
        if not delivered:
            return

    sent = await _send_json(
        websocket,
        {
            "type": "stream_end",
            "incident_id": str(incident.id),
            "status": incident.status,
            "event_count": len(events),
        },
    )
    if sent:
        await _safe_close(websocket, 1000)
