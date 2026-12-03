"""Bulk Target Import Service for CSV and Plain Text formats."""
import csv
import io
import json
import logging
from typing import Dict, Any, List, Optional
from sqlalchemy.orm import Session
from app.models import Target, TargetTechnology, ActivityHistory, ActivityAction
from app.models.enums import TargetStatus, TargetPriority, ScopeType
from app.services.url_normalizer import normalize_url, InvalidURLException
from app.services.ssrf_protector import validate_url_safety, SSRFValidationError
from app.services.discovery_service import probe_target_metadata

logger = logging.getLogger(__name__)


def parse_csv_targets(content: str) -> List[Dict[str, Any]]:
    """Parse CSV text and detect URL/Domain, Name, Org, Category, Tags, and Priority."""
    items = []
    # Strip potential BOM
    if content.startswith('\ufeff'):
        content = content[1:]

    reader = csv.reader(io.StringIO(content))
    rows = [r for r in reader if any(field.strip() for field in r)]
    if not rows:
        return items

    first_row = [c.strip().lower() for c in rows[0]]
    url_col_idx = 0
    name_col_idx = None
    org_col_idx = None
    category_col_idx = None
    tags_col_idx = None
    priority_col_idx = None
    notes_col_idx = None
    city_col_idx = None

    has_header = False
    for idx, col in enumerate(first_row):
        if col in ("url", "website_url", "target_url", "site_url", "web_url", "domain", "target_domain", "host", "address", "site") or col.endswith("_url"):
            url_col_idx = idx
            has_header = True
        elif col in ("name", "target_name", "title", "company_name", "organization_name") or col.endswith("_name"):
            name_col_idx = idx
            has_header = True
        elif col in ("org", "organization", "company"):
            org_col_idx = idx
            has_header = True
        elif col in ("category", "sector", "type"):
            category_col_idx = idx
            has_header = True
        elif col in ("city", "location", "region", "district", "place"):
            city_col_idx = idx
            has_header = True
        elif col in ("tags", "tag"):
            tags_col_idx = idx
            has_header = True
        elif col in ("priority", "severity", "level"):
            priority_col_idx = idx
            has_header = True
        elif col in ("notes", "description", "note"):
            notes_col_idx = idx
            has_header = True
        elif col == "target":
            url_col_idx = idx
            has_header = True

    data_rows = rows[1:] if has_header else rows

    for row in data_rows:
        if len(row) <= url_col_idx:
            continue
        raw_url = row[url_col_idx].strip()
        if not raw_url:
            continue

        item = {
            "raw_url": raw_url,
            "name": row[name_col_idx].strip() if name_col_idx is not None and len(row) > name_col_idx else None,
            "organization": row[org_col_idx].strip() if org_col_idx is not None and len(row) > org_col_idx else None,
            "category": row[category_col_idx].strip() if category_col_idx is not None and len(row) > category_col_idx else None,
            "city": row[city_col_idx].strip() if city_col_idx is not None and len(row) > city_col_idx else None,
            "tags": row[tags_col_idx].strip() if tags_col_idx is not None and len(row) > tags_col_idx else None,
            "priority": row[priority_col_idx].strip().upper() if priority_col_idx is not None and len(row) > priority_col_idx else "MEDIUM",
            "notes": row[notes_col_idx].strip() if notes_col_idx is not None and len(row) > notes_col_idx else None,
        }
        items.append(item)

    return items


def parse_txt_targets(content: str) -> List[Dict[str, Any]]:
    """Parse newline-delimited text of target URLs or domains."""
    items = []
    lines = content.splitlines()
    for line in lines:
        cleaned = line.strip()
        # Skip empty lines and comments
        if not cleaned or cleaned.startswith(("#", "//", ";")):
            continue
        items.append({"raw_url": cleaned, "priority": "MEDIUM"})
    return items


def process_bulk_import(
    db: Session,
    raw_content: str,
    format_type: str = "AUTO",  # "CSV", "TXT", or "AUTO"
    default_category: Optional[str] = None,
    default_tags: Optional[str] = None,
    default_priority: str = "MEDIUM",
    probe_metadata: bool = False,
    allow_private: bool = False,
) -> Dict[str, Any]:
    """
    Execute batch validation, normalization, deduplication, and import of targets.
    Enforces SSRF controls on each record.
    """
    cleaned_content = raw_content.strip()
    if not cleaned_content:
        return {
            "total_submitted": 0,
            "created_count": 0,
            "skipped_duplicate_count": 0,
            "failed_count": 0,
            "results": [],
        }

    # Format detection
    if format_type.upper() == "AUTO":
        first_line = cleaned_content.splitlines()[0]
        if "," in first_line or ";" in first_line or "\t" in first_line:
            parsed_items = parse_csv_targets(cleaned_content)
        else:
            parsed_items = parse_txt_targets(cleaned_content)
    elif format_type.upper() == "CSV":
        parsed_items = parse_csv_targets(cleaned_content)
    else:
        parsed_items = parse_txt_targets(cleaned_content)

    results = []
    created_count = 0
    duplicate_count = 0
    failed_count = 0

    # Cache existing domains from database
    existing_domains = {d[0].lower() for d in db.query(Target.domain).all()}
    batch_seen_domains = set()

    for item in parsed_items:
        raw_url = item["raw_url"]
        # 1. URL Normalization
        try:
            norm_res = normalize_url(raw_url)
            domain = norm_res["domain"].lower()
            canonical_url = norm_res["normalized_url"]
        except InvalidURLException as e:
            failed_count += 1
            results.append({
                "raw": raw_url,
                "status": "FAILED_SYNTAX",
                "reason": str(e),
            })
            continue

        # 2. SSRF & DNS Safety Check
        try:
            _, _, resolved_ips = validate_url_safety(canonical_url, allow_private=allow_private, require_resolvable=False)
        except SSRFValidationError as e:
            failed_count += 1
            results.append({
                "raw": raw_url,
                "domain": domain,
                "status": "FAILED_SSRF",
                "reason": str(e),
            })
            continue
        except Exception as e:
            failed_count += 1
            results.append({
                "raw": raw_url,
                "domain": domain,
                "status": "FAILED_DNS",
                "reason": str(e),
            })
            continue

        # 3. Duplicate Domain Detection
        if domain in existing_domains or domain in batch_seen_domains:
            duplicate_count += 1
            results.append({
                "raw": raw_url,
                "domain": domain,
                "status": "SKIPPED_DUPLICATE",
                "reason": f"Domain '{domain}' already exists in database or active batch.",
            })
            continue

        batch_seen_domains.add(domain)

        # 4. Determine Fields
        target_name = item.get("name") or domain
        org = item.get("organization")
        cat = item.get("category") or default_category
        tags_val = item.get("tags") or default_tags
        priority_val = item.get("priority") or default_priority
        if priority_val not in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            priority_val = "MEDIUM"
        notes_val = item.get("notes")
        city_val = item.get("city")
        meta_dict = {"city": city_val} if city_val else None

        # 5. Optional Metadata Probe
        website_title = None
        cms_val = None
        detected_techs = []
        if probe_metadata:
            try:
                probe_res = probe_target_metadata(canonical_url, allow_private=allow_private, probe_security_txt=False)
                if probe_res.get("success"):
                    website_title = probe_res.get("title")
                    cms_val = probe_res.get("cms")
                    detected_techs = probe_res.get("technologies", [])
            except Exception as e:
                logger.warning("Optional probe failed for %s: %s", canonical_url, e)

        # 6. Create Database Record
        new_target = Target(
            name=target_name,
            domain=domain,
            url=canonical_url,
            website_title=website_title,
            cms=cms_val,
            category=cat,
            tags=tags_val,
            priority=priority_val,
            organization=org,
            status=TargetStatus.ACTIVE.value,
            notes=notes_val,
            metadata_json=json.dumps(meta_dict) if meta_dict else None,
            scope_type=ScopeType.IN_SCOPE.value,
            scope_rules=f"In-scope base URL: {canonical_url}",
            rate_limit_per_min=60,
        )
        db.add(new_target)
        db.flush()

        # Add detected technologies if probed
        for tech in detected_techs:
            tech_rec = TargetTechnology(
                target_id=new_target.id,
                name=tech["name"],
                category=tech.get("category"),
                version=tech.get("version"),
                confidence_score=tech.get("confidence_score", 1.0),
                detection_source=tech.get("detection_source", "Discovery Probe"),
            )
            db.add(tech_rec)

        # Log Activity
        act = ActivityHistory(
            target_id=new_target.id,
            action=ActivityAction.CREATE.value,
            entity_type="Target",
            entity_id=new_target.id,
            details=json.dumps({"domain": domain, "import_source": format_type}),
        )
        db.add(act)

        existing_domains.add(domain)
        created_count += 1
        results.append({
            "raw": raw_url,
            "domain": domain,
            "url": canonical_url,
            "id": new_target.id,
            "status": "CREATED",
            "title": website_title,
            "cms": cms_val,
        })

    db.commit()

    return {
        "total_submitted": len(parsed_items),
        "created_count": created_count,
        "skipped_duplicate_count": duplicate_count,
        "failed_count": failed_count,
        "results": results,
    }
