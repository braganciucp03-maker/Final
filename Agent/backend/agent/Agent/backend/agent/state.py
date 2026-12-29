from pydantic import BaseModel, Field
from enum import Enum
from typing import Literal, TypedDict, Optional, List

class RiskLevel(str, Enum):
    """This is just the risk of the tool findings"""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

class Evidence(BaseModel):
    tool: str
    summary: str
    details: dict
    risk_level: str 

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
    evidence: List[Evidence]
    prosecutor_arg: dict[str, str] #holds a toolname, argument
    defender_arg: dict[str, str]# holds a toolname, argument

    verdict: Optional[str]
    confidence: Optional[float]
    summary: Optional[str]
    
