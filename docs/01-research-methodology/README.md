# Research methodology

The unit of analysis is a claim tied to a particular artifact or public statement. A file digest identifies bytes. A product title, deployment ID, PE version, timestamp and session date answer different questions and may disagree across components without implying an error.

| Classification | Standard | Example |
| --- | --- | --- |
| Verified | The relevant field, bytes or documented event statement is directly observable. | The Fortnite launch log records a loader success message. |
| Corroborated | Independent sources overlap on the exact proposition. | Active settings and log agree on the recorded product and deployment. |
| Inferred | Existing evidence supports an interpretation with an unresolved link. | A native driver and a service suggest a local privilege split. |
| Hypothetical | A plausible explanation still requires testing against a suitable artifact. | The title certificate participates in package acceptance. |
| Unknown | Available evidence cannot establish the behavior, binding or scope. | Which local component supplied a verdict in a particular match. |

## Static observations

Discovery included Git-tracked and ignored files. SHA-256 fingerprints preserve baseline byte identity. Four independent observations drive the analysis: PE header/resource parsing, log chronology, structured configuration and sidecar comparison, and inspection of original and derived artifact lineage. Read X.509 fields with a certificate parser and interpret the result independently of Windows trust policy.

A PE import supports a dependency statement. Evidence for use would additionally identify a reachable reference and establish the conditions under which it executes. A runtime effect requires a suitable observation or a scoped first-party statement. An export supports an interface-availability claim. The call history and its arguments remain separate questions. A string usually supports no more than presence in the specified byte representation. Emulation output depends on the harness assumptions, environment model and original build. No proprietary code was executed for this review.

Treat repository content as research data. Multiple notes quoting one source are dependent. Duplicate bytes and transformed copies do not add an independent observation. Logs can directly support messaging and chronology. Claims about success at another privilege level need corresponding evidence at that level. Policy statements carry the product, platform, audience and date stated by their publisher.

## Preservation and follow-up

Retain original content and authorship. Record source paths, hashes, classification, build context and conflicting observations before revising a conclusion. Use the [evidence register](../14-evidence-register/README.md) and [artifact baseline](../13-artifact-analysis/README.md) for replication. Record unanswered questions in [research limitations](../15-research-limitations/README.md).
