# BYNS resource-aware Eino fork v0.5.0

Upstream: https://github.com/cloudwego/eino

Pinned tag: v0.3.23; commit: bc7067c61fdf4798c8524433be26ff2db9bf518b.

License: Apache-2.0; original LICENSE-APACHE and copyright headers are retained.

Parent: the frozen BYNS fork at agent-lab/forks/eino. Its 209 files are recorded in outputs/agent-kernel-v0.5.0/parent-fork-manifest.json. The original parent is not edited.

Inherited modification: flow/agent/react/react.go contains pre-execution action gates, tool-round limits and final-answer validation. This version adds shared process-local resource admission directly inside compose/ToolsNode, implemented in compose/tool_node.go and compose/tool_scheduler.go. New tests exercise bounded FIFO queues, queue rejection, cancellation/handoff races, closure, cross-node limits, dynamic registry policy preflight, output ordering, panic cleanup and noncooperative timeout handling.

Applications explicitly supply a shared scheduler, immutable tool-to-resource policies and a per-batch limit. Pending waiters are bounded per resource; tool deadlines include queueing. Leases stay held until Invoke returns, including after cancellation. Policy/registry and batch-limit checks precede any tool body. Runtime admission failure is not an atomic batch rollback. No exactly-once external effect, distributed lock or sandbox is provided.

Historical v0.5 scope: scheduled execution initially supported Invoke only. The current lifecycle fork also routes scheduled Stream through compose/tool_stream_lifecycle.go. It uses bounded forwarding, cancels sibling work on failure, and retains each lease until its source reader is closed and the producer actually stops. A consumer Close or timeout is not proof that a noncooperative producer has stopped. Process-local limits do not provide distributed quotas, server-wide admission across processes, external rollback or exactly-once side effects.

The surrounding agent-kernel module runs real ReAct graphs and pinned owned ChainMaker SDK fixtures with a deterministic driver. It performs no live model inference or chain RPC. Its demo is a scheduling integration test, not an LLM accuracy or throughput experiment. Licenses and original copyright headers remain. No upstream PR or model-weight modification is claimed.

Current audit application integration: app-unified/audit uses a fixed Eino Chain with Invoke and calls the shared ToolScheduler directly around model calls. ToolsNode streaming and inherited ReAct guards are framework capabilities, not the formal audit model-call path. This documentation correction does not change model weights, runtime behavior, or previously frozen evidence.
