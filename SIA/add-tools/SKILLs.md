---
name: add-tool
description: Add a new information gathering tool to SIA.
---

# Add a New Tool

1. Inspect the existing tool architecture.
2. Read the base tool interface.
3. Define the tool input schema.
4. Define the tool output schema.
5. Implement the tool independently.
6. Add scope validation.
7. Add timeout and error handling.
8. Register the tool.
9. Add unit tests.
10. Add an integration test.
11. Document its capabilities and limitations.

Do not modify the Agent core unless required.
Do not allow arbitrary shell command construction.
Do not bypass the policy engine.