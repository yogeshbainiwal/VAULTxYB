from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from agent import agent_executor

app = FastAPI(title='Autonomous SDR Agent API')

class OutreachRequest(BaseModel):
    company_name: str
    value_prop: str
    language: str = 'English'

@app.get('/')
def health_check():
    return {'status': 'Agent Online', 'architecture': 'LangGraph + FastAPI'}

@app.post('/generate-outreach')
async def run_agent(request: OutreachRequest):
    try:
        initial_state = {'company_name': request.company_name, 'value_prop': request.value_prop, 'language': request.language, 'revision_count': 0}
        final_state = agent_executor.invoke(initial_state)
        return {'final_email': final_state['draft'], 'revisions_taken': final_state['revision_count'], 'last_critique': final_state['critique']}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
