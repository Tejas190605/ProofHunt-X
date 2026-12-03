"""
ProofHunt X — Phase AE Workstream E: API Research Workspace Service.

Features:
- OpenAPI 3.0 / Swagger 2.0 specification import and parsing.
- Endpoint inventory cataloguing (Method, Path, Parameters, Auth requirements).
- Sensitive response schema detection (PII, tokens, internal IDs).
- API version comparison and schema diffing.
- Generates endpoint-specific testing checklists.
- Never executes endpoints automatically without researcher approval.
"""
import json
import re
from typing import Dict, Any, List, Optional, Tuple
from sqlalchemy.orm import Session

from app.models.vulnerability_research import ApiEndpointInventory
from app.models.target import Target


class ApiResearchService:
    """Parses OpenAPI specifications and builds structured API research inventories."""

    SENSITIVE_KEYWORD_PATTERNS = [
        r"password", r"secret", r"token", r"api[_-]?key", r"auth[_-]?header",
        r"ssn", r"social[_-]?security", r"credit[_-]?card", r"cvv", r"private[_-]?key",
        r"internal[_-]?id", r"session[_-]?id", r"access[_-]?token",
    ]

    @classmethod
    def parse_openapi_spec(
        cls,
        db: Session,
        target_id: str,
        spec_content: str,  # JSON string
        version_tag: str = "v1",
    ) -> List[ApiEndpointInventory]:
        """Parses an OpenAPI 3.0 / Swagger specification into endpoint inventory records."""
        target = db.query(Target).filter(Target.id == target_id).first()
        if not target:
            raise ValueError(f"Target not found: {target_id}")

        try:
            spec = json.loads(spec_content)
        except Exception as e:
            raise ValueError(f"Failed to parse OpenAPI JSON specification: {str(e)}")

        openapi_version = spec.get("openapi") or spec.get("swagger", "3.0.0")
        paths = spec.get("paths", {})

        created_endpoints: List[ApiEndpointInventory] = []

        for path_str, path_item in paths.items():
            if not isinstance(path_item, dict):
                continue

            for method, operation in path_item.items():
                method_upper = method.upper()
                if method_upper not in ("GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"):
                    continue

                if not isinstance(operation, dict):
                    continue

                summary = operation.get("summary", "")
                desc = operation.get("description", "")
                op_id = operation.get("operationId", f"{method}_{path_str.replace('/', '_')}")
                tags = operation.get("tags", [])

                # Security / Auth required
                security = operation.get("security", spec.get("security", []))
                auth_required = bool(security and len(security) > 0)
                auth_schemes = [list(s.keys())[0] for s in security if isinstance(s, dict) and s]

                # Parameters
                parameters = operation.get("parameters", [])

                # Request body schema
                request_body = operation.get("requestBody", {})
                req_schema_str = json.dumps(request_body) if request_body else None

                # Response schemas
                responses = operation.get("responses", {})
                resp_schema_str = json.dumps(responses) if responses else None

                # Detect sensitive fields in schemas
                sensitive_fields = cls._detect_sensitive_fields(f"{req_schema_str or ''} {resp_schema_str or ''}")
                has_sensitive = len(sensitive_fields) > 0

                # Generate endpoint-specific testing checklist
                checklist = [
                    f"Test BOLA/IDOR on path parameters: {[p.get('name') for p in parameters if p.get('in') == 'path']}",
                    f"Verify HTTP method switching for {method_upper}",
                    f"Check auth requirements: {auth_schemes or 'Public / None'}",
                ]
                if method_upper in ("POST", "PUT", "PATCH"):
                    checklist.append("Probe for BOPLA / Mass Assignment on request body")
                if has_sensitive:
                    checklist.append(f"Inspect response for sensitive leakage: {sensitive_fields}")

                endpoint = ApiEndpointInventory(
                    target_id=target_id,
                    openapi_spec_version=str(openapi_version),
                    path=path_str,
                    http_method=method_upper,
                    operation_id=op_id,
                    summary=summary,
                    description=desc,
                    tags_json=json.dumps(tags),
                    auth_required=auth_required,
                    auth_schemes_json=json.dumps(auth_schemes),
                    parameters_json=json.dumps(parameters),
                    request_body_schema_json=req_schema_str,
                    response_schemas_json=resp_schema_str,
                    sensitive_response_detected=has_sensitive,
                    sensitive_fields_json=json.dumps(sensitive_fields),
                    version_tag=version_tag,
                    change_status="NEW",
                    test_status="UNTESTED",
                    checklist_json=json.dumps(checklist),
                )
                db.add(endpoint)
                created_endpoints.append(endpoint)

        db.commit()
        for ep in created_endpoints:
            db.refresh(ep)
        return created_endpoints

    @classmethod
    def _detect_sensitive_fields(cls, text: str) -> List[str]:
        """Detects sensitive field keywords in schema text."""
        found = set()
        text_lower = text.lower()
        for pat in cls.SENSITIVE_KEYWORD_PATTERNS:
            matches = re.findall(pat, text_lower)
            if matches:
                found.add(matches[0])
        return sorted(list(found))

    @classmethod
    def compare_api_versions(
        cls,
        db: Session,
        target_id: str,
        old_version_tag: str,
        new_version_tag: str,
    ) -> Dict[str, Any]:
        """Compares two API versions to identify added, deprecated, or modified endpoints."""
        old_eps = (
            db.query(ApiEndpointInventory)
            .filter(
                ApiEndpointInventory.target_id == target_id,
                ApiEndpointInventory.version_tag == old_version_tag,
            )
            .all()
        )
        new_eps = (
            db.query(ApiEndpointInventory)
            .filter(
                ApiEndpointInventory.target_id == target_id,
                ApiEndpointInventory.version_tag == new_version_tag,
            )
            .all()
        )

        old_map = {(ep.http_method, ep.path): ep for ep in old_eps}
        new_map = {(ep.http_method, ep.path): ep for ep in new_eps}

        added = []
        deprecated = []
        common = []

        for k, ep in new_map.items():
            if k not in old_map:
                added.append({"method": k[0], "path": k[1], "summary": ep.summary})
            else:
                common.append({"method": k[0], "path": k[1]})

        for k, ep in old_map.items():
            if k not in new_map:
                deprecated.append({"method": k[0], "path": k[1], "summary": ep.summary})

        return {
            "target_id": target_id,
            "old_version": old_version_tag,
            "new_version": new_version_tag,
            "added_endpoints_count": len(added),
            "deprecated_endpoints_count": len(deprecated),
            "common_endpoints_count": len(common),
            "added_endpoints": added,
            "deprecated_endpoints": deprecated,
        }
