"""Context-aware AI Security Assistant endpoints."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..core.database import get_db
from ..models import ChatConversation, ChatMessage, User
from ..schemas import ChatRequest, ChatResponse
from ..services.chat_service import handle_chat_message
from .deps import get_current_user

router = APIRouter(prefix="/api/chat", tags=["chat"])


@router.post("", response_model=ChatResponse)
async def send_chat(
    req: ChatRequest,
    db: Session = Depends(get_db),
    user: Optional[User] = Depends(get_current_user),
):
    """Send a question to the AI security assistant, optionally grounded in a scan_id."""
    if not req.message.strip():
        raise HTTPException(status_code=400, detail="Message cannot be empty.")
    return await handle_chat_message(
        db=db,
        message=req.message.strip(),
        user_id=user.id if user else None,
        conversation_id=req.conversation_id,
        scan_id=req.scan_id,
    )


@router.get("/conversations")
def list_conversations(
    db: Session = Depends(get_db),
    user: Optional[User] = Depends(get_current_user),
):
    q = db.query(ChatConversation)
    if user:
        q = q.filter(ChatConversation.user_id == user.id)
    rows = q.order_by(ChatConversation.created_at.desc()).limit(25).all()
    return {
        "conversations": [
            {
                "id": c.id,
                "scan_id": c.scan_id,
                "title": c.title,
                "created_at": c.created_at.isoformat() if c.created_at else None,
            }
            for c in rows
        ]
    }


@router.get("/conversations/{conversation_id}")
def get_conversation(
    conversation_id: str,
    db: Session = Depends(get_db),
    user: Optional[User] = Depends(get_current_user),
):
    conv = db.query(ChatConversation).filter(ChatConversation.id == conversation_id).first()
    if not conv:
        raise HTTPException(status_code=404, detail="Conversation not found.")
    if user and conv.user_id and conv.user_id != user.id and user.role != "admin":
        raise HTTPException(status_code=403, detail="Access denied.")
    msgs = db.query(ChatMessage).filter(ChatMessage.conversation_id == conv.id).order_by(ChatMessage.id.asc()).all()
    return {
        "id": conv.id,
        "scan_id": conv.scan_id,
        "title": conv.title,
        "messages": [
            {
                "id": m.id,
                "role": m.role,
                "content": m.content,
                "provider": m.provider,
                "created_at": m.created_at.isoformat() if m.created_at else None,
            }
            for m in msgs
        ],
    }
