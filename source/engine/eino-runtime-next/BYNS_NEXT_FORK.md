# Eino runtime next fork

Independent candidate copied from the project's v0.6 lifecycle fork of Eino v0.3.23 (upstream commit bc7067c61fdf4798c8524433be26ff2db9bf518b). Upstream Apache-2.0 license and earlier modifications are retained. The frozen v0.6 fork is unchanged.

2026-10-27 candidate: cancel-aware FIFO admission/handoff, bounded removal of already cancelled waiters before queue-full decisions, cumulative queue wait and lease holding nanosecond telemetry. Existing active tools keep leases until completion; no forced release for a tool ignoring cancellation. Live waiter FIFO order and per-resource limits are retained. Context cancellation racing with a grant remains cooperative.

The new audit-agent-next module links this fork. Local scheduler tests and live-model workflow comparisons are distinct evidence; these changes do not alter DeepSeek model weights or the provider's inference engine.
