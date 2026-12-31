# How the pieces fit together

*AI-assistance note: diagrams drawn with Claude.*

## One Scout run

Scout makes one judgment in the middle, with code on both sides of it and a human decision at the end.

```mermaid
flowchart TD
    feeds["Public feeds<br/>KEV, CERT-EU, SANS ISC"]:::code --> filter["Fetch and filter<br/>Keeps new, recent items"]:::code
    filter --> scout["Scout<br/>Judges relevance, no tools"]:::agent
    reqs["Requirements<br/>What matters to you"]:::human --> scout
    scout --> rules["Rule checks<br/>Inventory matches always stay"]:::code
    assets["Asset inventory<br/>Hidden from Scout"]:::code --> rules
    rules --> decision["Your decision<br/>Approve or reject digest"]:::human
    decision --> store[("Shared store<br/>Approved for later agents")]:::code

    classDef code fill:#EFEFEF,stroke:#5E5E5E,color:#2C2C2C
    classDef agent fill:#EEEDFE,stroke:#534AB7,color:#26215C
    classDef human fill:#FAEEDA,stroke:#854F0B,color:#412402
```

Gray is code or data, purple is an AI agent, and amber is a human.

Items and digests are saved before the decision, which then marks them approved or rejected. A later agent must check that mark.

## One Scribe run

Code finds the indicators and checks every answer. Scribe does the reading in three small tasks.

```mermaid
flowchart TD
    inbox["Approved Scout item<br/>or your own report"]:::human --> find["Find indicators<br/>and cited IDs"]:::code
    find --> facts["Scribe<br/>Records facts and names"]:::agent
    facts --> map["Scribe<br/>Maps behaviors to ATT&CK"]:::agent
    map --> judge["Scribe<br/>Judges each indicator"]:::agent
    judge --> rules["Rule checks<br/>Protected domains stay safe"]:::code
    attack["ATT&CK list"]:::code --> map
    never["Never-malicious list"]:::human --> rules
    rules --> decision["Your decision<br/>Approve or reject record"]:::human
    decision --> store[("Shared store<br/>STIX indicators and techniques")]:::code

    classDef code fill:#EFEFEF,stroke:#5E5E5E,color:#2C2C2C
    classDef agent fill:#EEEDFE,stroke:#534AB7,color:#26215C
    classDef human fill:#FAEEDA,stroke:#854F0B,color:#412402
```

## The six agents

Agents never talk to each other directly. Each leaves its work in the shared store, and later agents use only what a human approved.

```mermaid
flowchart TD
    scout["1. Scout<br/>Finds relevant items"]:::built --> store[("Shared store<br/>Agents reuse approved work only")]:::code
    extractor["2. Scribe<br/>Records facts and IOCs"]:::built <--> store
    triage["3. Vulnerability triage<br/>Patch now or wait?"]:::built <--> store
    store <-.-> hunt["4. Hunt drafter<br/>Drafts hunts and detections"]:::planned
    store <-.-> remediation["5. Remediation coordinator<br/>Tracks tickets and deadlines"]:::planned
    store <-.-> briefer["6. Briefer<br/>Writes for each audience"]:::planned

    classDef code fill:#EFEFEF,stroke:#5E5E5E,color:#2C2C2C
    classDef built fill:#EEEDFE,stroke:#534AB7,color:#26215C
    classDef planned fill:#FFFFFF,stroke:#5E5E5E,color:#2C2C2C,stroke-dasharray:5 4
```

Purple with solid lines is built. White with dashed lines is planned, as of 30 December 2026. Scribe reads the items approved from Scout's digest. Vulnerability triage does not read Scribe's records yet.
