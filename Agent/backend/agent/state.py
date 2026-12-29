from pydantic import BaseModel
from enum import Enum
from typing import Literal, TypedDict, Optional, List
class Verdict(BaseModel):
    verdict: Literal["phishing", "legitimate"]
    confidence: float #0.0 -1.0
    reasoning: str #2-4 sentences
class EmailInput(TypedDict, total=False):
    sender_email: Optional[str]
    subject: Optional[str]
    body: str

class Evidence(TypedDict, total=False):
    
    sender_domain: Optional[str]
    reply_to: Optional[str]
    reply_to_domain: Optional[str]
    return_path_domain: Optional[str]
    header_mismatches: List[dict]
    extracted_urls: List[str]
    extracted_domains: List[str]
class RiskLevel(str, Enum):
    """This is just the risk of the tool findings"""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"
class AgentState(TypedDict, total=False):
    """
    This is the shared state that will be available to all nodes
    """
    sender_email: Optional[str]
    receiver_email: Optional[str]
    date_time: Optional[str]
    subject: Optional[str]
    body: str

    extracted_urls: List[str]
    extracted_domains: List[str]
    tool_results: List[Evidence]

    verdict: Optional[str]
    confidence: Optional[float]
    summary: Optional[str]
    
