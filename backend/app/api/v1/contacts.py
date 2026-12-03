"""Module 14: Contact Intelligence and VDP Policies API Router."""
from typing import List, Optional
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session
from app.database import get_db
from app.models import ContactChannel, DisclosurePolicy, Target
from app.schemas.contact import (
    ContactChannelCreate,
    ContactChannelUpdate,
    ContactChannelResponse,
    ContactDiscoveryRequest,
    ContactDiscoveryResponse,
    DisclosurePolicyCreate,
    DisclosurePolicyResponse,
)
from app.schemas.common import ResponseEnvelope, PaginatedResponse
from app.services.contact_intelligence import ContactIntelligenceService
from app.exceptions import EntityNotFoundException
from app.utils.query_builder import apply_search, apply_sorting, paginate_query

router = APIRouter()


@router.get("/contacts", response_model=ResponseEnvelope[PaginatedResponse[ContactChannelResponse]], summary="List All Contact Channels")
def list_contacts(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    target_id: Optional[str] = Query(None, description="Filter by target UUID"),
    contact_type: Optional[str] = Query(None, description="Filter by contact type"),
    is_verified: Optional[bool] = Query(None, description="Filter by verification status"),
    search: Optional[str] = Query(None, description="Search destination, notes, or source URL"),
    sort_by: Optional[str] = Query("created_at"),
    sort_order: Optional[str] = Query("desc"),
    db: Session = Depends(get_db),
):
    """List contact channels with filtering, pagination, and full-text search."""
    query = db.query(ContactChannel)

    if target_id:
        query = query.filter(ContactChannel.target_id == target_id)
    if contact_type:
        query = query.filter(ContactChannel.contact_type == contact_type.upper())
    if is_verified is not None:
        query = query.filter(ContactChannel.is_verified == is_verified)

    query = apply_search(query, ContactChannel, search, ["destination", "notes", "source_url", "verification_notes"])
    query = apply_sorting(query, ContactChannel, sort_by, sort_order)
    items, total, pages = paginate_query(query, page, page_size)

    return ResponseEnvelope(
        data=PaginatedResponse(
            items=items,
            total=total,
            page=page,
            page_size=page_size,
            pages=pages,
        )
    )


@router.post("/contacts/discover", response_model=ResponseEnvelope[ContactDiscoveryResponse], summary="Discover Official Contact Channels")
async def discover_contact_channels(payload: ContactDiscoveryRequest, db: Session = Depends(get_db)):
    """
    Autonomously discovers and verifies official contact channels without guessing email addresses.
    Probes security.txt, security pages, disclosure portals, explicit mailto links, and feedback pages.
    """
    target = db.query(Target).filter(Target.id == payload.target_id).first()
    if not target:
        raise EntityNotFoundException("Target", payload.target_id)

    initial_count = db.query(ContactChannel).filter(ContactChannel.target_id == target.id).count()

    channels = await ContactIntelligenceService.discover_and_save(
        db=db,
        target=target,
        url=payload.url,
        probe_security_txt=payload.probe_security_txt,
        probe_pages=payload.probe_pages,
    )

    final_count = db.query(ContactChannel).filter(ContactChannel.target_id == target.id).count()
    new_added = final_count - initial_count

    return ResponseEnvelope(
        message=f"Discovered {len(channels)} official contact channels ({new_added} newly recorded)",
        data=ContactDiscoveryResponse(
            target_id=target.id,
            domain=target.domain,
            discovered_contacts=channels,
            total_found=len(channels),
            new_added=new_added,
            message="Official contact channels parsed from primary authoritative sources.",
        ),
    )


@router.post("/contacts/{contact_id}/verify", response_model=ResponseEnvelope[dict], summary="Re-Verify Contact Channel")
async def verify_contact_channel(contact_id: str, db: Session = Depends(get_db)):
    """Re-verifies an existing contact channel against its declared destination or source URL."""
    contact = db.query(ContactChannel).filter(ContactChannel.id == contact_id).first()
    if not contact:
        raise EntityNotFoundException("ContactChannel", contact_id)

    result = await ContactIntelligenceService.verify_channel(contact)
    db.commit()
    db.refresh(contact)

    return ResponseEnvelope(message="Contact channel verification complete", data=result)


@router.post("/targets/{target_id}/contacts", response_model=ResponseEnvelope[ContactChannelResponse], status_code=status.HTTP_201_CREATED, summary="Add Contact Channel")
def add_contact_channel(target_id: str, payload: ContactChannelCreate, db: Session = Depends(get_db)):
    """Add a verified disclosure channel (security.txt, email, form)."""
    target = db.query(Target).filter(Target.id == target_id).first()
    if not target:
        raise EntityNotFoundException("Target", target_id)

    contact = ContactChannel(
        target_id=target.id,
        contact_type=payload.contact_type.value if hasattr(payload.contact_type, "value") else str(payload.contact_type),
        destination=payload.destination,
        source_url=payload.source_url,
        is_verified=payload.is_verified,
        verification_notes=payload.verification_notes or "Manually registered and verified by researcher.",
        last_verified_at=datetime.now(timezone.utc) if payload.is_verified else None,
        pgp_key_url=payload.pgp_key_url,
        is_primary=payload.is_primary,
        notes=payload.notes,
    )
    db.add(contact)
    db.commit()
    db.refresh(contact)

    return ResponseEnvelope(message="Contact channel added", data=contact)


@router.get("/targets/{target_id}/contacts", response_model=ResponseEnvelope[List[ContactChannelResponse]], summary="Get Target Contacts")
def list_target_contacts(target_id: str, db: Session = Depends(get_db)):
    """List contact channels for a specific target."""
    contacts = db.query(ContactChannel).filter(ContactChannel.target_id == target_id).all()
    return ResponseEnvelope(data=contacts)


@router.get("/contacts/{contact_id}", response_model=ResponseEnvelope[ContactChannelResponse], summary="Get Single Contact Channel")
def get_contact_channel(contact_id: str, db: Session = Depends(get_db)):
    """Retrieve details of a single contact channel."""
    contact = db.query(ContactChannel).filter(ContactChannel.id == contact_id).first()
    if not contact:
        raise EntityNotFoundException("ContactChannel", contact_id)
    return ResponseEnvelope(data=contact)


@router.put("/contacts/{contact_id}", response_model=ResponseEnvelope[ContactChannelResponse], summary="Update Contact Channel")
def update_contact_channel(contact_id: str, payload: ContactChannelUpdate, db: Session = Depends(get_db)):
    """Update contact channel attributes or notes."""
    contact = db.query(ContactChannel).filter(ContactChannel.id == contact_id).first()
    if not contact:
        raise EntityNotFoundException("ContactChannel", contact_id)

    update_dict = payload.model_dump(exclude_unset=True)
    if "contact_type" in update_dict and hasattr(update_dict["contact_type"], "value"):
        update_dict["contact_type"] = update_dict["contact_type"].value

    for k, v in update_dict.items():
        setattr(contact, k, v)

    db.commit()
    db.refresh(contact)
    return ResponseEnvelope(message="Contact channel updated", data=contact)


@router.delete("/contacts/{contact_id}", response_model=ResponseEnvelope[dict], summary="Delete Contact Channel")
def delete_contact_channel(contact_id: str, db: Session = Depends(get_db)):
    """Delete a contact channel."""
    contact = db.query(ContactChannel).filter(ContactChannel.id == contact_id).first()
    if not contact:
        raise EntityNotFoundException("ContactChannel", contact_id)

    db.delete(contact)
    db.commit()
    return ResponseEnvelope(message="Contact channel deleted", data={"id": contact_id})


@router.post("/targets/{target_id}/policy", response_model=ResponseEnvelope[DisclosurePolicyResponse], summary="Set Disclosure Policy")
def set_disclosure_policy(target_id: str, payload: DisclosurePolicyCreate, db: Session = Depends(get_db)):
    """Set or update vulnerability disclosure policy (VDP) terms and safe harbor rules."""
    target = db.query(Target).filter(Target.id == target_id).first()
    if not target:
        raise EntityNotFoundException("Target", target_id)

    policy = db.query(DisclosurePolicy).filter(DisclosurePolicy.target_id == target_id).first()
    if not policy:
        policy = DisclosurePolicy(target_id=target.id, **payload.model_dump(exclude={"target_id"}))
        db.add(policy)
    else:
        for k, v in payload.model_dump(exclude={"target_id"}).items():
            setattr(policy, k, v)

    db.commit()
    db.refresh(policy)
    return ResponseEnvelope(message="Disclosure policy saved", data=policy)


@router.get("/targets/{target_id}/policy", response_model=ResponseEnvelope[Optional[DisclosurePolicyResponse]], summary="Get Disclosure Policy")
def get_disclosure_policy(target_id: str, db: Session = Depends(get_db)):
    """Retrieve disclosure policy for a target."""
    policy = db.query(DisclosurePolicy).filter(DisclosurePolicy.target_id == target_id).first()
    return ResponseEnvelope(data=policy)
