"""Data sanitization utilities to prevent sensitive system leakage."""
import os
import re
from typing import Optional


def sanitize_file_path(path: Optional[str]) -> Optional[str]:
    """
    Sanitize filesystem paths to prevent revealing internal Windows directories or user profiles.
    Converts absolute host paths into safe relative vault URIs.
    Example: 'C:\\Users\\tejas\\ProofHunt X\\data\\evidence\\shot.png' -> 'vault://evidence/shot.png'
    """
    if not path:
        return None

    # Normalize backslashes
    clean_path = path.replace("\\", "/")

    # Check for known vault patterns
    if "data/evidence" in clean_path:
        sub = clean_path.split("data/evidence", 1)[-1].lstrip("/")
        return f"vault://evidence/{sub}"
    elif "data/" in clean_path:
        sub = clean_path.split("data/", 1)[-1].lstrip("/")
        return f"vault://{sub}"

    # Strip Windows drive letters and user paths
    clean_path = re.sub(r"^[A-Za-z]:", "", clean_path)
    clean_path = re.sub(r"^/Users/[^/]+/", "/", clean_path, flags=re.IGNORECASE)

    # Return safe basename or relative token
    base_name = os.path.basename(clean_path)
    return f"vault://artifacts/{base_name}"


def mask_secret_value(value: Optional[str]) -> str:
    """Mask sensitive secret values (API keys, tokens, passwords)."""
    if not value:
        return ""
    return "********"

