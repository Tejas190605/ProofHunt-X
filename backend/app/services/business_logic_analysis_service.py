"""
ProofHunt X — Phase AE Workstream F: Business Logic Analysis Service.

Evaluates multi-step workflow integrity and business constraints:
- Missing workflow validation / step skipping
- Inconsistent state machine transitions
- Duplicate transaction / replay handling
- Price and quantity parameter tampering
- Race condition hypotheses
- Requires demonstrated security impact before confirming a vulnerability.
"""
from typing import Dict, Any, List, Optional
import json
from datetime import datetime, timezone
from sqlalchemy.orm import Session

from app.models.vulnerability_research import BusinessLogicScenario
from app.models.target import Target


class BusinessLogicAnalysisService:
    """Assists the researcher in structuring and validating business logic hypotheses."""

    VALID_SCENARIO_TYPES = [
        "WORKFLOW_BYPASS",
        "STATE_TRANSITION",
        "REPLAY_TRANSACTION",
        "PRICE_TAMPERING",
        "QUANTITY_MANIPULATION",
        "RACE_CONDITION",
    ]

    @classmethod
    def create_scenario(
        cls,
        db: Session,
        target_id: str,
        scenario_type: str,
        title: str,
        workflow_steps: List[str],
        state_machine: Optional[Dict[str, List[str]]] = None,
        bypass_attempt_step: Optional[int] = None,
        synthetic_data_used: bool = True,
    ) -> BusinessLogicScenario:
        """Initializes a new business logic analysis scenario."""
        target = db.query(Target).filter(Target.id == target_id).first()
        if not target:
            raise ValueError(f"Target not found: {target_id}")

        scen_type = scenario_type.upper()
        if scen_type not in cls.VALID_SCENARIO_TYPES:
            raise ValueError(f"Invalid scenario_type: {scenario_type}. Must be one of {cls.VALID_SCENARIO_TYPES}")

        scenario = BusinessLogicScenario(
            target_id=target_id,
            scenario_type=scen_type,
            title=title,
            workflow_steps_json=json.dumps(workflow_steps),
            state_machine_json=json.dumps(state_machine or {}),
            bypass_attempt_step=bypass_attempt_step,
            synthetic_data_used=synthetic_data_used,
            impact_demonstrated=False,
            validation_result="UNTESTED",
        )
        db.add(scenario)
        db.commit()
        db.refresh(scenario)
        return scenario

    @classmethod
    def evaluate_workflow_bypass(
        cls,
        db: Session,
        scenario_id: str,
        skipped_step_index: int,
        final_operation_status: int,
        server_processed_operation: bool,
        impact_description: Optional[str] = None,
    ) -> BusinessLogicScenario:
        """
        Evaluates whether skipping an intermediate validation step (e.g. payment, approval, OTP)
        allowed the final operation to complete successfully.
        """
        scenario = db.query(BusinessLogicScenario).filter(BusinessLogicScenario.id == scenario_id).first()
        if not scenario:
            raise ValueError(f"Scenario not found: {scenario_id}")

        # Impact demonstrated if backend accepted final operation despite skipped step
        if final_operation_status in (200, 201) and server_processed_operation:
            scenario.impact_demonstrated = True
            scenario.impact_description = impact_description or (
                f"Workflow Bypass Confirmed: Skipped step {skipped_step_index} was not enforced by the server; "
                f"final operation completed with HTTP {final_operation_status}."
            )
            scenario.validation_result = "HYPOTHESIS_CONFIRMED"
        else:
            scenario.impact_demonstrated = False
            scenario.impact_description = f"Workflow integrity confirmed: Server rejected operation with HTTP {final_operation_status}."
            scenario.validation_result = "HYPOTHESIS_REFUTED"

        db.commit()
        db.refresh(scenario)
        return scenario

    @classmethod
    def evaluate_numerical_tampering(
        cls,
        db: Session,
        scenario_id: str,
        tampered_field: str,
        tampered_value: float,
        final_balance_or_price: float,
        server_accepted: bool,
    ) -> BusinessLogicScenario:
        """Evaluates price, discount, or quantity manipulation."""
        scenario = db.query(BusinessLogicScenario).filter(BusinessLogicScenario.id == scenario_id).first()
        if not scenario:
            raise ValueError(f"Scenario not found: {scenario_id}")

        if server_accepted and (tampered_value <= 0.0 or final_balance_or_price < 0.0):
            scenario.impact_demonstrated = True
            scenario.impact_description = (
                f"Numerical Validation Flaw: Server accepted {tampered_field} = {tampered_value}, "
                f"resulting in negative or zero settlement of {final_balance_or_price}."
            )
            scenario.validation_result = "HYPOTHESIS_CONFIRMED"
        else:
            scenario.impact_demonstrated = False
            scenario.impact_description = "Numerical validation enforced: Negative or zero values rejected by backend."
            scenario.validation_result = "HYPOTHESIS_REFUTED"

        db.commit()
        db.refresh(scenario)
        return scenario
