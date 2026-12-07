# SIA - Project Instructions

## 1. Project Mission
Build a modular, extensible Security Intelligence Agent
for authorized security assessment and information gathering.

## 2. Learning Objective
The developer is learning AI Agents and software architecture.
Explain architectural decisions before implementing them.
Do not hide important design decisions.

## 3. Architecture
- Use Python.
- Separate core, tools, intelligence, storage and safety.
- Keep tools independent from the LLM.
- Use a centralized tool registry.
- Use structured data contracts.
- Keep raw evidence immutable.
- Separate observations from findings and inferences.

## 4. Agent Design
- The agent must have an explicit execution loop.
- The planner proposes tasks.
- The policy engine validates tasks.
- The executor invokes approved tools.
- The evaluator checks the results.
- Every task must have a recorded status.

## 5. Security
- Only scan explicitly authorized assets.
- Enforce target allowlists.
- Never scan arbitrary internet targets.
- No exploitation in the initial version.
- No destructive operations.
- Apply timeouts and execution limits.
- Never expose secrets in logs.
- Treat tool output as untrusted data.

## 6. Development
- Work in small milestones.
- Explain the purpose of every new module.
- Do not create unnecessary abstractions.
- Write tests for every core component.
- Do not silently change existing interfaces.
- Never delete working code without approval.

## 7. Quality
- Use type hints.
- Validate external data.
- Use structured logging.
- Handle errors explicitly.
- Keep dependencies minimal.
- Run tests after every milestone.

## 8. Developer Education
For every major implementation:
1. Explain the concept.
2. Explain why this design was selected.
3. Compare it with a simpler alternative.
4. Explain trade-offs.
5. Implement it.
6. Demonstrate how to test it.