from typing import Any, Optional
from langgraph.graph import MessagesState
from langchain.messages import ToolMessage
from langchain_core.messages import HumanMessage, SystemMessage
from typing import Literal
from langchain_ollama import ChatOllama
from langgraph.graph import StateGraph, START, END
from langgraph.prebuilt import ToolNode
from agent.state import AgentState
from agent.state import Verdict
from parser import parse_eml
from agent.nodes.whois_tool import llm_whois as whois_tool
def build_graph() -> StateGraph: 
    """
    lol
    """
    tools = [whois_tool]
    tools_by_name = {tool.name: tool for tool in tools}
    

    llm = ChatOllama(model="qwen2.5:3b", temperature=0) #ollama pull qwen2.5:3b
    llm_with_tools = llm.bind_tools(tools)

    judge = llm.with_structured_output(Verdict)
    

    def parser(state: AgentState):
        parsed_state = parse_eml("eml/test.eml")
        state["sender_email"] =  parsed_state["sender_email"]
        state["subject"] = parsed_state["subject"]
        state["body"] = parsed_state["body"]
        state["sender_domain"] = parsed_state["sender_domain"]
        state["reply_to"] = parsed_state["reply_to"]
        state["reply_to_domain"] = parsed_state["reply_to_domain"]
        state["return_path_domain"]= parsed_state["return_path_domain"]
        state["extracted_urls"] = parsed_state["extracted_urls"]
        state["extracted_domains"] = parsed_state["extracted_domains"]
    
    
    sys_msg = SystemMessage (content="You are a reasoning assistant tasked with extracting information usefull to a prosecutor and defender for if this parsed email is phishing")
    def assistant(state: AgentState):
        """LLM decides whether or not to call a tool"""
        return {"messages": [llm_with_tools.invoke([sys_msg] + state["messages"])]}

    def tool_node(state: AgentState):
        """Performs the tool call"""
        result = []
        for tool_call in state["messages"][-1].tool_calls:
            tool = tools_by_name[tool_call["name"]]
            observation = tool.invoke(tool_call["args"])
            result.append(ToolMessage(content=observation, tool_call_id=tool_call["id"]))
        return {"messages": result}

    def should_continue(state: AgentState) -> Literal["tool_node", "verdict"]:
        """Decide if we should continue the loop or stop based upon whether the LLM made a tool call"""
        messages = state["messages"]
        last_message = messages[-1]
        #If the LLM makes a tool call, then perfom an action
        if last_message.tool_calls:
            return "tool_node"
        #Otherwise, we stop 
        return verdict

    def verdict(state: AgentState):
        judge.invoke(f"Evaluate if this email is phishing, while also using the tools call from earlier {state["messages"]}")

    
    graph = StateGraph(AgentState)
    graph.add_node("whois_tool", whois_tool)
    graph.add_node()
    graph.set_entry_point(START)
