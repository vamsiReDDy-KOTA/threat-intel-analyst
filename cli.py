import asyncio
import sys
from backend.app.agent.orchestrator import AgentOrchestrator

async def run_cli():
    print("=================================================================")
    print("   AEGIS-AI: Conversational Threat Intelligence Analyst (CLI)   ")
    print("   EC-Council Assessment Submission | Dual-Layer Security Active")
    print("=================================================================")
    print("Type your threat intel queries below (or 'exit' / 'reset').\n")

    agent = AgentOrchestrator()

    while True:
        try:
            user_input = input("\033[94mAnalyst > \033[0m").strip()
            if not user_input:
                continue
            if user_input.lower() in ["exit", "quit"]:
                print("Exiting AEGIS Analyst Terminal. Goodbye!")
                break
            if user_input.lower() == "reset":
                agent = AgentOrchestrator()
                print("\033[93m[System] Context memory reset.\033[0m\n")
                continue

            response, trace = await agent.process_query(user_input)

            print("\n" + "="*60)
            print(f"\033[92m[Intent: {response['intent']}] | [Confidence: {response['confidence']['percentage']}% ({response['confidence']['rating']})]\033[0m")
            print(f"\033[93m[Trace Latency: {trace.latency_ms} ms] | [Tokens: {trace.tokens_estimated}]\033[0m")
            print("="*60)
            print(response['answer'])
            print("="*60 + "\n")

        except (KeyboardInterrupt, EOFError):
            print("\nExiting AEGIS Terminal.")
            break

if __name__ == "__main__":
    asyncio.run(run_cli())
