"""SQLAlchemy query helpers for filtering, searching, sorting, and pagination."""
from typing import Any, Tuple, List, Optional
from sqlalchemy.orm import Query
from sqlalchemy import asc, desc


def apply_search(query: Query, model: Any, search_term: Optional[str], search_fields: List[str]) -> Query:
    """Apply case-insensitive ILIKE search across designated model attributes."""
    if not search_term or not search_fields:
        return query

    clauses = []
    term = f"%{search_term.strip()}%"
    for field_name in search_fields:
        if hasattr(model, field_name):
            col = getattr(model, field_name)
            clauses.append(col.ilike(term))

    if clauses:
        from sqlalchemy import or_
        query = query.filter(or_(*clauses))
    return query


def apply_sorting(
    query: Query,
    model: Any,
    sort_by: Optional[str],
    sort_order: str = "desc",
    default_sort_field: str = "created_at"
) -> Query:
    """Apply dynamic sorting with direction validation."""
    field_to_use = sort_by if sort_by and hasattr(model, sort_by) else default_sort_field
    if not hasattr(model, field_to_use):
        return query

    col = getattr(model, field_to_use)
    direction_func = asc if sort_order.lower() == "asc" else desc
    return query.order_by(direction_func(col))


def paginate_query(query: Query, page: int, page_size: int) -> Tuple[List[Any], int, int]:
    """Execute pagination and calculate total records and total page count."""
    total = query.count()
    items = query.offset((page - 1) * page_size).limit(page_size).all()
    pages = (total + page_size - 1) // page_size if total > 0 else 1
    return items, total, pages

