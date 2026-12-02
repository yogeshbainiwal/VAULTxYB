import os
from typing import TypedDict
from langchain_google_genai import ChatGoogleGenerativeAI
from langgraph.graph import StateGraph, END

llm = ChatGoogleGenerativeAI(model='gemini-2.5-flash', temperature=0.7)

class AgentState(TypedDict):
    company_name: str
    value_prop: str
    language: str
    draft: str
    critique: str
    revision_count: int

def draft_email(state: AgentState):
    prompt = f'You are an elite B2B sales strategist. Write a short, high-converting cold email to {state["company_name"]}. Our offering: {state["value_prop"]}. Target Language: {state["language"]} (If Japanese, use natural, respectful business Keigo). Previous Critique: {state.get("critique", "None")}. Write ONLY the email body under 120 words.'
    response = llm.invoke(prompt)
    return {'draft': response.content, 'revision_count': state.get('revision_count', 0) + 1}

def critique_email(state: AgentState):
    prompt = f'Analyze this cold email draft for {state["company_name"]}:\n{state["draft"]}\nEvaluate if it sounds robotic, is culturally accurate for {state["language"]}, and is concise. If ready to send, reply ONLY with: APPROVED. Otherwise give 2 bullet points to fix it.'
    response = llm.invoke(prompt)
    return {'critique': response.content}

def should_continue(state: AgentState):
    if 'APPROVED' in state['critique'].upper() or state['revision_count'] >= 3:
        return END
    return 'drafter'

workflow = StateGraph(AgentState)
workflow.add_node('drafter', draft_email)
workflow.add_node('critic', critique_email)
workflow.set_entry_point('drafter')
workflow.add_edge('drafter', 'critic')
workflow.add_conditional_edges('critic', should_continue, {END: END, 'drafter': 'drafter'})
agent_executor = workflow.compile()
