"""
This is the WHOIS Node, it checks the sender domain registration
age, registrar, and expiry using whois
"""
import time
from typing import Any 
from agent.state import AgentState, Evidence
from datetime import datetime, timezone
from langchain_core import tool

#https://www.cybercrimeinfocenter.org/phishing-activity-year-over-year-registrars-may-april-2025
SUSPICIOUS_REGISTRARS = [
    "namecheap", "godaddy", "enom", "namesilo", "dynadot",
    "porkbun", "hostinger", "dominet"
]

def _parse_whois_date(date_value) -> datetime | None:
    if date_value is None: 
        return None
    if isinstance(date_value, list):
        date_value = date_value[0] if date_value else None
    if isinstance(date_value, datetime):
        return date_value
    if isinstance(date_value, str):
        try: 
            from dateutil import parser as dataparser
            return dataparser.parse(date_value)
        except Exception:
            return None
    return None
@tool
def llm_whois(state: AgentState):
    """
    Who is node: Checks the sender registration details. Looks up
    domain age, registrar and expiry, Young domains are suspicious and 
    suspicious registrars are indicating phishing

    Args: 
        state: Current agent state with extracted_domains.

    Returns: updated state with WHOIS tool result appended
    """
    start_time = time.time()

    domains = state.get("extracted_domains", [])
    sender_email = state.get("sender_email")

    target_domain = None
    if sender_email and "@" in sender_email in sender_email:
        target_domain = sender_email.split("@")[-1].lower()
    elif domains: 
        target_domain = domains[0]

    if not target_domain: 
        tool_result = {
            "tool": "whois_tool",
            "summary": "No sender domain available for WHOIS lookup",
            "details": {"error": "No domain to query"},
            "risk_level": "low",
            
        }
        existing_results = list(state.get("tool_results", []))
        existing_results.append(tool_result)
        return {"tool_results": existing_results}

    details = {"domain": target_domain}
    risk_factors = []
    overall_risk = "low"

    try: 
        import whois
        w = whois.whois(target_domain)

        creation_date = _parse_whois_date(w.creation_date)
        if creation_date:
            if creation_date.tzinfo is None:
                creation_date = creation_date.replace(tzinfo=timezone.utc)
            now = datetime.now(timezone.utc)
            age_days = (now - creation_date).days

            details["creation_date"] = creation_date.isoformat()
            details["age_days"] = age_days

            if age_days < 30:
                risk_factors.append(f"Domain registered only {age_days} days ago (critical)")
                overall_risk = "critical"
            elif age_days < 365:
                risk_factors.append(f"Domain less than 1 year old ({age_days} days)")
                if overall_risk not in ["critical"]:
                    overall_risk = "high"

        else: 
            details["creation_date"] = "Unknown"

        expiry_date = _parse_whois_date(w.expiration_date)
        if expiry_date: 
            if expiry_date.tzinfo is None: 
                expiry_date = expiry_date.replace(tzinfo=timezone.utc)
            now = datetime.now(timezone.utc)
            days_to_expiry = (expiry_date - now).days

            details["expiry_date"] = expiry_date.isoformat()
            details["days_to_expiry"] = days_to_expiry

            if days_to_expiry < 30:
                risk_factors.append(f"Domain expires in {days_to_expiry} days (throwaway)")

        registrar = str(w.registrar or "").lower()
        details["registrar"] = w.registrar or "Unknown"

        if any (sr in registrar for sr in SUSPICIOUS_REGISTRARS):
            risk_factors.append(f"Registrar '{w.registrar}' is commonly abused")

        registrant = str(w.name or w.org or "").lower()
        if any(p in registrant for p in ["privacy", "redacted", "protection", "proxy", "whoisguard"]):
            details["privacy_protected"] = True
            risk_factors.append("Registrant information is privacy-protected")

        details["country"] = w.country or "Unknown"

    except Exception as e: 
        details["error"] = f"WHOIS lookup failed: {str(e)}"
        risk_factors.append("WHOIS lookup failed (domain may not exist or be blocked)")
        overall_risk = "medium"

    if len(risk_factors) >= 3 and overall_risk not in ["critical"]:
        overall_risk = "high"
    elif len(risk_factors) >= 1 and overall_risk == "low":
        overall_risk = "medium"

    if risk_factors: 
        summary = f"Domain '{target_domain}': {'; '.join(risk_factors[:2])}."
    else: 
        summary = f"Domain '{target_domain}' appears to be legitimately registered"

    tool_result = {
        "tool": "whois_tool",
        "summary": summary,
        "details": details,
        "risk_level": overall_risk,
    }
    existing_results = list(state.get("tool_results", []))
    existing_results.append(tool_result)
    return {"tool_results": existing_results}