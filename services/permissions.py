"""مصفوفة الصلاحيات (4.4.3). تُفحص في طبقة الخدمات قبل أي عملية."""
PERMISSIONS = {
    "create_case":        {"investigator"},
    "register_evidence":  {"examiner", "custodian"},
    "transfer_custody":   {"examiner", "custodian"},
    "run_analysis":       {"examiner"},
    "review_entities":    {"investigator", "supervisor"},
    "write_report":       {"examiner"},
    "approve_report":     {"supervisor"},
    "revoke_report":      {"supervisor"},
    "view_audit":         {"supervisor", "auditor"},
    "manage_users":       {"auditor"},
    "view_evidence":      {"examiner", "investigator", "custodian", "supervisor"},   # ◐ ضمن قضاياه، والمشرف الكل
}


def allowed(role: str, action: str) -> bool:
    return role in PERMISSIONS.get(action, set())


def require(role: str, action: str):
    if not allowed(role, action):
        raise PermissionError("غير مسموح")
