# بداية ربط النية بالمترجم والمحقّق

مقتطفات من طلب العمل الأصلي على المرحلة الأولى.

> You are tasked with executing Milestone 1 of the AutoSDN-MTD project: Wiring the Intent -> Compiler -> Verifier architecture.

> QVA is 100% deterministic (NO LLM inside QVA).

> Scoped to 3 strategies only: `decoy_redirect`, `ip_mutation`, `path_reroute`.

> When a proposal receives `SOFT_REJECT`, feed `cycle.verification.overall_reason` back into the retry loop so the MSA can adjust its intent.

التنفيذ الحالي موضّح في [بنية المشروع](../ARCHITECTURE.md).
