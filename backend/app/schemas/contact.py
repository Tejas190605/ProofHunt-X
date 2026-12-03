"""Contact Channels and Disclosure Policy Schemas."""
from datetime import datetime
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field, ConfigDict
from app.models.enums import ContactType


class ContactChannelBase(BaseModel):
    contact_type: ContactType = ContactType.EMAIL
    destination: str = Field(..., min_length=3, max_length=255)
    source_url: Optional[str] = Field(None, description="Official public source URL where contact is published")
    is_verified: bool = Field(False, description="Verification status of the contact channel")
    verification_notes: Optional[str] = Field(None, description="Diagnostic notes detailing verification source")
    last_verified_at: Optional[datetime] = Field(None, description="Timestamp of latest verification check")
    pgp_key_url: Optional[str] = Field(None, description="PGP public key URL for encrypted disclosures")
    is_primary: bool = Field(False, description="Primary reporting channel flag")
    notes: Optional[str] = Field(None, description="Additional notes or instructions")


class ContactChannelCreate(ContactChannelBase):
    target_id: str


class ContactChannelUpdate(BaseModel):
    contact_type: Optional[ContactType] = None
    destination: Optional[str] = None
    source_url: Optional[str] = None
    is_verified: Optional[bool] = None
    verification_notes: Optional[str] = None
    pgp_key_url: Optional[str] = None
    is_primary: Optional[bool] = None
    notes: Optional[str] = None


class ContactChannelResponse(ContactChannelBase):
    id: str
    target_id: str
    created_at: datetime
    updated_at: datetime
    model_config = ConfigDict(from_attributes=True)


class ContactDiscoveryRequest(BaseModel):
    target_id: str = Field(..., description="Target UUID to discover contact channels for")
    url: Optional[str] = Field(None, description="Specific URL or domain (defaults to target's configured URL)")
    probe_security_txt: bool = Field(default=True, description="Probe RFC 9116 security.txt")
    probe_pages: bool = Field(default=True, description="Probe security, contact, advisory, and feedback pages")


class ContactDiscoveryResponse(BaseModel):
    target_id: str
    domain: str
    discovered_contacts: List[ContactChannelResponse] = []
    total_found: int = 0
    new_added: int = 0
    message: str


class DisclosurePolicyBase(BaseModel):
    policy_url: Optional[str] = None
    security_txt_url: Optional[str] = None
    safe_harbor: bool = False
    bounty_offered: bool = False
    hall_of_fame: bool = False
    guidelines: Optional[str] = None
    out_of_scope_text: Optional[str] = None
    response_sla_days: int = Field(default=30, ge=1)


class DisclosurePolicyCreate(DisclosurePolicyBase):
    target_id: str


class DisclosurePolicyResponse(DisclosurePolicyBase):
    id: str
    target_id: str
    created_at: datetime
    updated_at: datetime
    model_config = ConfigDict(from_attributes=True)
