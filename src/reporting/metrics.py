"""Resource consumption and execution cost tracking."""

from typing import Optional
from src.models.report import CostMetrics, ObservedEvidence, InferredExplanations


class CostAccountant:
    """Calculates resource consumption, token expenditures, and dollar costs."""

    # Baseline cost estimates (in USD)
    SOCKET_REQUEST_COST = 0.000002
    BROWSER_RUN_COST = 0.000500
    LLM_PROMPT_TOKEN_COST = 0.000003      # $3.00 / 1M tokens
    LLM_COMPLETION_TOKEN_COST = 0.000015  # $15.00 / 1M tokens

    @classmethod
    def compute_metrics(
        cls,
        evidence: ObservedEvidence,
        explanations: Optional[InferredExplanations] = None,
        prompt_tokens: int = 0,
        completion_tokens: int = 0,
    ) -> CostMetrics:
        """Compute comprehensive cost and resource footprint."""
        # Tier 1 count: 1 DNS + 1 SSL (if https) + HTTP requests (1 + redirect hops)
        hops = len(evidence.http.redirect_chain)
        t1_count = 1 + (1 if evidence.target_url.lower().startswith("https") else 0) + 1 + hops

        # Tier 2 browser flag
        t2_launched = bool(evidence.browser and evidence.browser.executed)

        # Tier 3 LLM flag
        t3_invoked = False
        if explanations and explanations.triage_triggered:
            if explanations.reasoning_engine == "claude-p":
                t3_invoked = True

        # Calculate estimated cost
        cost = t1_count * cls.SOCKET_REQUEST_COST
        if t2_launched:
            cost += cls.BROWSER_RUN_COST
        if t3_invoked or prompt_tokens > 0 or completion_tokens > 0:
            cost += (prompt_tokens * cls.LLM_PROMPT_TOKEN_COST) + (completion_tokens * cls.LLM_COMPLETION_TOKEN_COST)

        return CostMetrics(
            tier1_requests_count=t1_count,
            tier2_browser_launched=t2_launched,
            tier3_llm_invoked=t3_invoked,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            estimated_cost_usd=round(cost, 6),
        )
