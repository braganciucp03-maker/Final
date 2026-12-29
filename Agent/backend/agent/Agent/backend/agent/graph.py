from typing import Any, Optional
from langchain_ollama import ChatOllama
from langgraph.graph import StateGraph, START, END
from agent.state import AgentState
from agent.nodes import (
    whois_tool,
)
def build_graph() -> StateGraph: 
    """
    lol
    """
    graph = StateGraph(AgentState)
    graph.add_node("whois_tool", whois_tool.llm_whois)
    graph.set_entry_point(START)
    tools = [whois_tool]
    llm = ChatOllama(model="qwen2.5:3b", temperature=0) #ollama pull qwen2.5:3b
