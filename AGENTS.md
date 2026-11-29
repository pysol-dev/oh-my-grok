# Agent rules

## Automate anything that does not need judgment

Anything that can be scripted, webhooked, or otherwise automated without a bot, an agent, or weekly Grok Bot usage MUST be implemented that way. Do not add a Grok Bot routine, a cloud agent, or an LLM turn to poll, reconcile, restart a process, or classify a deterministic condition.

Agent and routine turns are for work that needs judgment. Trigger them only when something actionable has already happened. The usual shape is code that detects the condition and POSTs the existing Hephaestus webhook (or another already-configured hook) through the engine's outbound wake path. A routine that wakes up on a timer to look and usually find nothing is a polling routine. Do not add one.

New features must justify any polling routine in the change itself. "We already poll" is not a justification. Prefer a watchdog tick, a CLI or MCP ensure step, or a webhook fired by code.

`omg-stall-guard` and `omg-reconcile` were polling routines. Their work now runs in the host watchdog. See `docs/RUNBOOK.md`.
