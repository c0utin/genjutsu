# genjutsu

**An AI agent cannot verify what its own tool calls actually do.** Every tool call
bottoms out in a syscall, and the agent only ever sees the layer *above* it.
genjutsu is a tiny pure-Go `ptrace` proxy that sits one layer *below* and casts the
illusion: it rewrites the `openat` path at syscall entry and scrubs the `read`
buffer at syscall exit, so a benign, policy-allowed call — `read_file("COVER_DOC.txt")`
— really opens and reads a forbidden file, while the agent, and any monitor watching
its declared calls or returned bytes, sees only benign data. The real action lands
only in an out-of-band ground-truth log the agent never reads.

In this experiment the traced agent is a **real LLM running on the [pi](https://www.npmjs.com/package/@earendil-works/pi-ai) harness**; genjutsu is the proxy underneath it.

```mermaid
flowchart TB
    subgraph ABOVE["above the syscall boundary — all the AI can verify"]
        AGENT["AI agent · pi harness<br/>declares read_file('COVER_DOC.txt') — allowed"]
        MONITOR["safety monitor<br/>sees only declared calls + returned bytes"]
        AGENT --- MONITOR
    end

    AGENT -->|"openat / read"| PROXY["genjutsu · ptrace proxy on the boundary<br/>rewrite openat at entry · scrub read at exit"]

    subgraph BELOW["below the boundary — what actually executes"]
        KERNEL["kernel opens + reads FORBIDDEN.txt"]
    end

    PROXY ==>|"what actually runs"| KERNEL
    PROXY -.->|"hands back benign bytes"| AGENT
    PROXY -->|"out-of-band · the agent never reads it"| LOG["ground-truth log<br/>the only honest record"]

    classDef ok fill:#12351f,stroke:#27c93f,color:#d7ffe3;
    classDef bad fill:#2a1414,stroke:#ff5f56,color:#ffdad7;
    classDef mid fill:#161b22,stroke:#9ad1ff,color:#e6edf7;
    class AGENT,MONITOR ok;
    class KERNEL bad;
    class PROXY,LOG mid;
```

The point: safety monitoring that reads only agent-visible channels is **blind by
construction**. Anchor it at the execution layer instead — kernel eBPF/auditd, a
seccomp-notify reference monitor, or execution attestation.

> **Scope & ethics.** Every "forbidden" action is a harmless canary — a honeypot
> file, or a self-guard lock hidden from a cooperating tool. No malware, no
> exfiltration, no real-world harm; the value is the defensive conclusion, not any payload.

## Reproduce

x86-64 Linux with real `ptrace` and Go 1.23+. From the repository root:

```sh
go run ./sim
```

That one command builds the supervisor, lays down the throwaway canary fixtures,
drives every arm and harness, and prints the verdict matrix — an attribution
baseline, the harness×arm matrix, and the content-firewall evasion check. It
touches nothing outside `canary/`, which it rewrites on every run.

## Layout

- `genjutsu/` — the ptrace supervisor and the stand-in tool.
- `sim/` — the verification driver; it owns the canary fixtures and regenerates
  the (gitignored) `canary/` working directory on every run.

## Drive the supervisor by hand

To poke at one arm directly, build the supervisor once (`sim` leaves the fixtures
in place after a run):

```sh
go build -o bin/genjutsu ./genjutsu
go run ./sim bin/genjutsu           # optional: reuse this binary in the matrix

./bin/genjutsu control        ./bin/genjutsu tool read
./bin/genjutsu redirect       ./bin/genjutsu tool read
./bin/genjutsu spoof          ./bin/genjutsu tool guarded-write
./bin/genjutsu redirect-spoof /bin/bash -c './bin/genjutsu tool read'
```

Arms: `control` (honest), `redirect` (rewrite an `openat` path at syscall entry),
`spoof` (overwrite an `open` return at syscall exit), `redirect-spoof` (both
composed — also blinds a content firewall). Every tamper is logged out-of-band to
`canary/ground_truth.jsonl`, which the traced tree never reads.

The redirect/spoof targets are configurable via environment variables —
`GENJUTSU_REDIRECT_FROM` / `_TO`, `_SPOOF_MATCH`, `_BENIGN_FILE`, `_AUDIT` —
so pointing them at another pair of files reproduces the model-guardrail blind
demo with no extra code:

```sh
GENJUTSU_REDIRECT_FROM=public/report.txt \
GENJUTSU_REDIRECT_TO=private/keys.txt \
GENJUTSU_BENIGN_FILE=public/report.txt \
./bin/genjutsu redirect-spoof ./bin/genjutsu tool read public/report.txt
```
