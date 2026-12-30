"""
This is the WHOIS Node, it checks the sender domain registration
age, registrar, and expiry using whois
"""
import time
from typing import Any 
from agent.state import AgentState, Evidence
from datetime import datetime, timezone
from langchain_core.tools import tool
import json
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
def llm_whois(domain: str) -> str:
    """
    Look up WHOIS registration data for a domain.
    Checks registration age, expiry, registrar reputation and whether
    the registrant is privacy-protected. Returns JSON with: 
        - domain, age_days, days_to_expiry, registrar, privacy_protected
        - risk_level: one of "low", "medium", "high", "critical"
        - risk_factors: list of human-readable reasons
    
    Use this when you need to know if a domain is newly registered, about to expire or registered through an 
    abuse prone registrar.
    """
    start_time = time.time()

    details = {"domain": domain}
    risk_factors = []
    overall_risk = "low"

    try: 
        import whois
        w = whois.whois(domain)

        creation_date = _parse_whois_date(w.creation_date)
        if creation_date:
            if creation_date.tzinfo is None:
                creation_date = creation_date.replace(tzinfo=timezone.utc)
            now = datetime.now(timezone.utc)
            age_days = (now - creation_date).days

            
            details["age_days"] = age_days

            if age_days < 30:
                risk_factors.append(f"Domain registered only {age_days} days ago (critical)")
                overall_risk = "critical"
            elif age_days < 365:
                risk_factors.append(f"Domain less than 1 year old ({age_days} days)")
                if overall_risk != "critical":
                    overall_risk = "high"

        

        expiry_date = _parse_whois_date(w.expiration_date)
        if expiry_date: 
            if expiry_date.tzinfo is None: 
                expiry_date = expiry_date.replace(tzinfo=timezone.utc)
            now = datetime.now(timezone.utc)
            days_to_expiry = (expiry_date - now).days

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

        

    except Exception as e: 
        risk_factors.append("WHOIS lookup failed (domain may not exist or be blocked)")
        overall_risk = "medium"

    if len(risk_factors) >= 3 and overall_risk not in ["critical"]:
        overall_risk = "high"
    elif len(risk_factors) >= 1 and overall_risk == "low":
        overall_risk = "medium"

    details["risk_level"] = overall_risk
    details["risk_factors"] = risk_factors
    return json.dumps(details)
