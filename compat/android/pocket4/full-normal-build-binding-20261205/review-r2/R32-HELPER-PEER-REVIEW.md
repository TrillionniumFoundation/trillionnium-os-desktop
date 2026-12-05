# Independent read-only review of the recovered R32 helper controllers

Reviewed source files:

| Source | Bytes | SHA256 |
|---|---:|---|
| Original R31 root | 8476 | `5a60192605b8867b24409cf9698d688dee60090fc50acb4fb4fedf466f63412e` |
| Original R31 driver | 10907 | `a27a36dc115eba6253ec02533295189bc0154c18e8f7ca8524251863cb020cb0` |
| R32 root template | 9793 | `3fe2bf2b0ff1133825ffc225aa0b53622889a7005d8c5685a9ceb39d3f9b62c4` |
| R32 driver template | 13733 | `46738996519199d0adedd2b8969f2a14acb069dfef2942af7f32f0ed5ce2fb23` |
| Two-layer actual binder | 4743 | `e2ce28727bb3bdf528fb0ceea4724b257dff6854c40f9f78bcea76bc7101c07a` |

The controllers are under `/workspace/scratch/cc15097a39fc/p4-r32-controller-recovery/`. This review made no source changes, no H requests and no executable or runtime tests.

The six root helper functions `stamp`, `f9`, `save`, `original`, `tree`, and `owners` have identical ASTs to the actual R31 source. The canonical helper and protected input roots remain fixed. The old helper is the original R31 SHA and size, with its exact prior receipt node checked. Both original and new program bodies receive the existing complete SHA and F9/name checks. The new r9 descriptor must also equal the explicit actual binding node.

The first reference census still precedes staging. The R32 successor adds a second complete census of the original old helper immediately before the single atomic replacement, followed by another held/named old-node comparison. It refuses incomplete census or any live reference. It does not signal other processes. The new stage remains create-only, full-byte checked and fsynced; publication remains one replacement relative to the retained parent directory descriptor.

All 72 protected input nodes and directories must compare equal before and after the helper change. The two real help invocations still validate the original required custody arguments. The root result is created only after successful helper verification; the driver then checks the actual clean source and unchanged head before creating the final R32 receipt. The result field names match the final full-volume capture contract, including the explicit tree and integer release 32.

The unbound driver embeds the unbound root template as a literal. This is intentional, and binding only the outer driver would be insufficient. The separately reviewed actual binder fixes both levels: it reads the real r9 receipt with Python integers, checks both template hashes, replaces the independent root BINDING, replaces the driver's BINDING, and then replaces the entire ROOT_SCRIPT constant with that bound root. It requires `ast.literal_eval(ROOT_SCRIPT).encode()` to equal the independent bound root bytes exactly. It creates only local output files and executes neither helper.

No new unresolved defect was found in this narrowed successor comparison. This conclusion is a source review, not a claim that the R32 helper has already been published. The inherited driver timeout/unknown-result boundary remains: inspect the original intent, published marker, result and original root process lifecycle before any further action; never replay the replacement merely because the outer driver receipt is missing.
