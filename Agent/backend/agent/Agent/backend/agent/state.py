from pydantic import BaseModel, Field
from enum import Enum
from typing import Literal, TypedDict, Optional, List, Annotated
from langchain_core.messages import AnyMessage, HumanMessage
from langgraph.graph.message import add_messages

class RiskLevel(str, Enum):
    """This is just the risk of the tool findings"""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

class Evidence(BaseModel):
    """Tool result summary"""
    tool: str
    summary: str
    details: dict
    risk_level: str 

class Verdict(BaseModel):
    """Judge output"""
    verdict: str = Field(description="One of: phishing, legitimate")
    confidence: float = Field(ge=0.0, le=1.0)
    summary: str

class AgentState(TypedDict, total=False):
    """
    This is the shared state that will be available to all nodes
    """
    sender_email: Optional[str]
    reply_to: Optional[str]
    sender_domain: Optional[str]
    reply_to_domain: Optional[str]
    return_path_domain: Optional[str]
    date_time: Optional[str]
    subject: Optional[str]
    body: str

    extracted_urls: List[str]
    extracted_domains: List[str]
    evidence: List[Evidence]
    prosecutor_arg: dict[str, str] #holds a toolname, argument
    defender_arg: dict[str, str]# holds a toolname, argument

    assessment : Optional[Verdict]
    
    messages: Annotated[list[AnyMessage], add_messages]
    
