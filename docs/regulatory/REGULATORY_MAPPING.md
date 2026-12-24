# Regulatory Mapping for VCP Supervision Node

This document maps regulatory requirements to VCP Supervision Node capabilities across 9 jurisdictions. The mapping is design intent; it does not determine regulatory compliance.

## Document Information

| Field | Value |
|-------|-------|
| Document ID | VSO-POC-REGMAP-001 |
| Version | 1.0 |
| Date | January 2026; AI Act timing correction 10 November 2026; corrections 25 December 2026 |
| Status | Reference Document |

> **Corrections — 25 December 2026.** These points were checked against the
> primary sources linked in each section and corrected in place: the EU
> clock-synchronisation source (§1, §7, §9.1), the AI Act rows on log retention
> (§2.1, §5), the DORA article headings and time limits (§3), the source for EU
> order records (§4.1), and the statement in §2.2 that the architecture satisfies
> SEC Rule 17a-4. Rows for the UK, Japan, Singapore, Hong Kong, Australia, Canada
> and Switzerland, and the US rows apart from the notes added here, were not
> re-checked and remain as written in January 2026. No code is changed: the
> reference strings in `src/` still name RTS 25, and the EU non-HFT class and the
> DORA targets in the code follow the earlier text (see the notes in §1.1 and §3.3).

## Evidence Grade Classification

All regulatory references are classified by evidence strength:

| Grade | Description | Authority Level |
|-------|-------------|-----------------|
| **Primary Law** | EU Regulations, national laws | Highest legal authority |
| **RTS/ITS** | Delegated/implementing regulations | Legal binding force |
| **Regulator Rule** | FCA Handbook, SEC Rules | Regulatory authority |
| **Regulator Guidance** | Supervisory guidance | Soft law / best practice |
| **SRO Rule** | Self-regulatory organization rules | Industry standard |

---

## 1. Timestamp Precision Requirements

### 1.1 Jurisdiction Comparison

| Jurisdiction | HFT Precision | Non-HFT Precision | UTC Sync | Evidence Grade | Regulation |
|-------------|---------------|-------------------|----------|----------------|------------|
| **EU** | 100µs | See EU note | Required | Primary Law (RTS) | Delegated Reg. (EU) 2025/1155 Art.11-16, Annex IV |
| **UK** | 100µs | 1ms | Required | Primary Law | UK RTS 25 |
| **US (Exchange)** | 100µs | - | NIST | Primary Law | CAT NMS Plan |
| **US (BD)** | - | 50ms | NIST | Primary Law | FINRA Rule 4590 |
| **Japan** | ms (recommended) | ms (recommended) | NICT | Regulator Guidance | FIEA Guidelines |
| **Singapore** | - | 1 second | Recommended | Regulator Guidance | MAS TRM |
| **Hong Kong** | µs | ms | Recommended | Regulator Guidance | SFC Guidelines |
| **Australia** | RTS 25 aligned | ms | UTC | Primary Law | ASIC MIR |
| **Canada** | 50ms | ms | Required | Primary Law | UMIR 10.14 |
| **Switzerland** | MiFID-like | ms | Required | Regulator Guidance | FINMA 2013/8 |

**EU note (25 December 2026).** RTS 25 (Delegated Regulation (EU) 2017/574) was
repealed with effect from 2 March 2026 by Delegated Regulation (EU) 2025/1155
(Articles 25 and 26). In Annex IV of that Regulation:

- Table 2 (members, participants and users of a trading venue) sets a maximum
  divergence from UTC of 100 µs, with a timestamp granularity of 0.1 µs or better,
  for high-frequency algorithmic trading, and 1 second for voice trading,
  request-for-quote systems that need human intervention, and negotiated
  transactions. The Official Journal HTML of Table 2 shows no row for other trading
  activity, for which RTS 25 set 1 ms.
- Table 1 (trading venues and systematic internalisers) sets 1 ms where
  gateway-to-gateway latency exceeds 1 ms, and otherwise 100 µs with a granularity
  of 0.1 µs or better.
- Articles 14 and 15 set 1 ms for designated publishing entities, approved
  publication arrangements and consolidated tape providers. Article 16 keeps the
  traceability and annual-review duties.

The PoC's `EU` / `NON_HFT` requirement (1 ms, `MILLISECOND`) follows RTS 25 and has
no counterpart in Table 2. The granularity the PoC checks for `EU` / `HFT`
(`MICROSECOND`) is coarser than 0.1 µs.

**US note (25 December 2026).** On 20 November 2026 the SEC proposed to rescind
Rule 613 of Regulation NMS and to add a new Rule 17a-26 (Release No. 34-106950,
File No. S7-2026-40; comments due 25 January 2027). The proposal is not final. The
US rows describe the rules in force.

### 1.2 VCP Implementation

```
ClockSyncStatus Mapping:
├── PTP_LOCKED    → <1µs accuracy  → meets the VCP Platinum clock-sync indicator; regulatory compliance not determined
├── NTP_SYNCED    → <1ms accuracy  → meets the VCP Gold clock-sync indicator; regulatory compliance not determined
├── BEST_EFFORT   → Variable       → Warning for regulated entities
└── UNRELIABLE    → Unknown        → Rejected for all jurisdictions
```

Clock-sync status and precision are submitted metadata, not independent clock measurements. The mapping above does not demonstrate achieved accuracy or regulatory compliance.

### 1.3 Primary Source URLs

- EU clock synchronisation, Delegated Regulation (EU) 2025/1155, Articles 11–16 and Annex IV: https://eur-lex.europa.eu/eli/reg_del/2025/1155/oj
- RTS 25 (Delegated Regulation (EU) 2017/574), repealed with effect from 2 March 2026: https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:32017R0574
- SEC proposal on Rule 613 and Rule 17a-26, File No. S7-2026-40: https://www.sec.gov/rules-regulations/2026/11/s7-2026-40
- CAT NMS: https://www.catnmsplan.com/sites/default/files/2020-07/CAT-NMS-Plan-as-of-July-2020.pdf
- FINRA 4590: https://www.finra.org/rules-guidance/rulebooks/finra-rules/4590

---

## 2. Audit Trail Integrity Requirements

### 2.1 Jurisdiction Comparison

| Jurisdiction | Immutability | Audit Trail | Retention | Evidence Grade | Regulation |
|-------------|--------------|-------------|-----------|----------------|------------|
| **EU** | Required | Required | 5 years | Primary Law | MiFID II Art.17 |
| **EU (AI)** | Not specified | Logging capability (high-risk AI systems) | Logs: at least 6 months. Technical documentation: 10 years | Primary Law | AI Act Art.12, 18, 19(1), 26(6) |
| **UK** | Required | Required | 5-7 years | Primary Law | UK MiFID II |
| **US** | WORM or Audit Trail | Required | 6 years | Primary Law | SEC 17a-4 |
| **Japan** | Required | Required | 7-10 years | Primary Law | FIEA, Companies Act |
| **Singapore** | Required | Required | 5 years | Regulator Guidance | MAS TRM |
| **Hong Kong** | Required | Required | 7 years | Regulator Guidance | SFC Guidelines |
| **Australia** | Required | Required | 7 years | Primary Law | ASIC MIR |
| **Canada** | Required | Required | 7 years | Primary Law | NI 23-103 |
| **Switzerland** | Required | Required | 5-10 years | Regulator Guidance | FINMA 2013/8 |

**EU (AI) note (25 December 2026).** This row previously read "Required / Required /
10 years / AI Act Art.18". Article 18 concerns technical documentation and related
documents, kept for 10 years after a high-risk AI system is placed on the market or
put into service. Automatically generated logs are kept under Article 19(1)
(providers) and Article 26(6) (deployers) for at least six months, unless Union or
national law provides otherwise. Article 12 requires a logging capability; it does
not use the word "immutable". These Articles apply to high-risk AI systems, and
whether a trading system is one requires classification (see §8.1).

### 2.2 SEC Rule 17a-4 (2022 Amendment)

The 2022 amendments (Release No. 34-96034) added an audit-trail alternative to the
WORM requirement for electronic recordkeeping systems (Rule 17a-4(f)(2)(i)).

**Audit-trail alternative, in summary**:
- A complete time-stamped audit trail of modifications and deletions
- The date and time of actions that create, modify or delete a record
- The ability to recreate the original record if it is modified or deleted

**VCP relevance**: a Merkle tree with an external anchor makes later modification of
anchored records detectable. Whether a recordkeeping system meets Rule 17a-4(f) is a
determination for the broker-dealer and its regulators; this PoC does not establish it.

*Corrected 25 December 2026.* This section previously said the architecture
"satisfies these requirements", cited paragraph (f)(2)(ii)(A), and showed a sentence
in quotation marks that could not be verified against the release. The summary above
follows the SEC's description of the amendments.

### 2.3 VCP Implementation

```
Integrity Verification:
├── Signature (Ed25519)     → Per-event authenticity
├── Merkle Tree (RFC 6962)  → Batch integrity
├── External Anchor         → Independent timestamp
│   ├── TSA (RFC 3161)      → Legal presumption (eIDAS)
│   └── Blockchain          → Decentralized proof
└── Hash Chain              → Sequential integrity
```

### 2.4 Primary Source URLs

- SEC 17a-4 (2022): https://www.sec.gov/files/rules/final/2022/34-96034.pdf
- SEC, summary of the amendments to the electronic recordkeeping requirements: https://sec.gov/investment/amendments-electronic-recordkeeping-requirements-broker-dealers
- eIDAS Art.42: https://eur-lex.europa.eu/eli/reg/2014/910/oj

---

## 3. Incident Reporting Requirements

### 3.1 Jurisdiction Comparison

| Jurisdiction | Initial Report | Intermediate | Final | Evidence Grade | Regulation |
|-------------|----------------|--------------|-------|----------------|------------|
| **EU (DORA)** | 4 hours from classification, at most 24 hours from awareness* | 72 hours from the initial notification | 1 month from the latest intermediate report | Primary Law + RTS | DORA Art.19; Delegated Reg. (EU) 2025/301 Art.5 |
| **UK** | 72 hours | As needed | Resolution+30d | Regulator Guidance | PS21/3 |
| **US (Reg SCI)** | Immediate | 24 hours | 30 days | Primary Law | Regulation SCI |
| **Singapore** | Hours | Ongoing | 30 days | Regulator Guidance | MAS TRM |
| **Australia** | 72 hours | Ongoing | Post-event | Primary Law | ASIC MIR |

*Note (corrected 25 December 2026): the reporting duty for major ICT-related incidents is in DORA Article 19, and the time limits are in Article 5 of Delegated Regulation (EU) 2025/301. The initial notification is due within 4 hours of classifying the incident as major and no later than 24 hours after the entity became aware of it; the intermediate report within 72 hours of the initial notification; the final report within one month of the latest intermediate report. Article 5 has further provisions that this table does not reproduce.

### 3.2 DORA Framework Structure

```
DORA Incident Reporting:
├── Framework (Primary Law, Regulation (EU) 2022/2554)
│   ├── Article 17: ICT-related incident management process
│   ├── Article 18: Classification of incidents and cyber threats
│   ├── Article 19: Reporting of major ICT-related incidents
│   ├── Article 20: Harmonisation of reporting content and templates
│   ├── Article 21: Centralisation of reporting
│   ├── Article 22: Supervisory feedback
│   └── Article 23: Payment-related incidents (certain entities)
│
└── Details (RTS/ITS)
    ├── Classification criteria
    ├── Time limits (Delegated Regulation (EU) 2025/301, Article 5)
    ├── Templates
    └── Submission procedures
```

The article labels were corrected on 25 December 2026; the earlier tree placed
classification in Article 19 and reporting in Article 20.

### 3.3 VCP Implementation

```python
# DORAReporter (alias of DORAReportingSupport) operational targets (PoC approximations)
INITIAL_REPORT_TARGET_HOURS = 4          # After classification
INTERMEDIATE_REPORT_TARGET_HOURS = 72    # After the previous report
FINAL_REPORT_TARGET_DAYS = 30            # After resolution
```

These targets approximate Article 5 of Delegated Regulation (EU) 2025/301 and differ
from it: the code does not apply the 24-hour limit counted from awareness, it counts
the final report as 30 days from resolution where the Regulation counts one month
from the latest intermediate report, and `check_reporting_deadlines` counts the
initial target from detection. The module prepares data; it does not determine
whether a report was on time.

### 3.4 Primary Source URLs

- DORA: https://eur-lex.europa.eu/eli/reg/2022/2554/oj
- Delegated Regulation (EU) 2025/301 (content and time limits of incident reports): https://eur-lex.europa.eu/eli/reg_del/2025/301/oj
- EBA DORA RTS: https://www.eba.europa.eu/activities/single-rulebook/regulatory-activities/operational-resilience
- UK PS21/3: https://www.bankofengland.co.uk/prudential-regulation/publication/2021/march/operational-resilience-of-fmis-policy-statement
- Regulation SCI: https://www.sec.gov/rules/final/2014/34-73639.pdf

---

## 4. On-Demand Submission Requirements

### 4.1 Jurisdiction Comparison

| Jurisdiction | Deadline | Content | Evidence Grade | Regulation |
|-------------|----------|---------|----------------|------------|
| **UK (FCA)** | 14 days | Evidence package | Regulator Rule | MAR 7A.3.9R |
| **EU** | On request; no fixed period in these provisions | Order and transaction records, kept for five years | Primary Law | MiFIR Art.25; MiFID II Art.17(2) |
| **US** | Upon request | Full audit trail | Primary Law | SEC 17a-4 |
| **Japan** | Upon request | Program details | Primary Law | FIEA |

The EU row was corrected on 25 December 2026. It previously cited "MiFID II Art.25",
which concerns suitability and appropriateness. The record-keeping duty for orders
and transactions is in Article 25 of Regulation (EU) No 600/2014 (MiFIR).

### 4.2 VCP Implementation

VCP Merkle proof generation enables immediate evidence package creation:

```
Evidence Package Contents:
├── VCP Events (relevant period)
├── Merkle Proofs (inclusion)
├── Anchor Records (TSA/BC)
├── Public Key Manifest
└── Verification Report (PDF/JSON)
```

### 4.3 Primary Source URLs

- FCA MAR 7A: https://www.handbook.fca.org.uk/handbook/MAR/7A
- MiFIR (Regulation (EU) No 600/2014): https://eur-lex.europa.eu/eli/reg/2014/600/oj

---

## 5. EU AI Act Requirements

### 5.1 Article Mapping

| Article | Requirement | VCP Component | Evidence Grade |
|---------|-------------|---------------|----------------|
| **Art.12** | Logging capability | VCP Event Chain | Primary Law |
| **Art.14** | Human oversight | HUMAN_OVERRIDE event | Primary Law |
| **Art.18** | Technical documentation kept 10 years | Not a log-retention rule; an anchor record is not technical documentation | Primary Law |
| **Art.19(1), Art.26(6)** | Logs kept at least 6 months | Retention is outside this PoC | Primary Law |

### 5.2 Article 12 vs Article 18 Distinction

**Article 12 (Record-keeping)**:
- Automatic event logging capability
- Traceability of AI system operation
- Runtime monitoring

**Article 18 (Documentation keeping)**:
- Technical documentation retention
- 10-year availability to authorities
- Post-market obligations

**Articles 19(1) and 26(6) (Automatically generated logs)**:
- Kept by providers and deployers for at least six months, unless Union or
  national law provides otherwise

Corrected 25 December 2026: the 10-year period in Article 18 does not apply to logs.
Articles 12, 14, 18, 19 and 26 apply to high-risk AI systems. Regulation (EU)
2026/1744 did not amend Articles 12, 19 or 26. ESMA's supervisory briefing on
algorithmic trading of 26 February 2026 (ESMA74-1505669079-10311, paragraph 46;
non-binding) states that AI-based algorithmic trading is currently outside the AI
Act's high-risk use cases and may fall under Article 50.

### 5.3 VCP Implementation

```
AI Act relevance (design intent, not a compliance finding):
├── Article 12: Logging Capability
│   └── VCP Event automatic generation
│
├── Article 14: Human Oversight
│   └── HUMAN_OVERRIDE event type
│
└── Articles 19(1) and 26(6): Log retention (at least 6 months)
    └── Not implemented; an external anchor is not a retention system
```

### 5.4 Primary Source URLs

- EU AI Act: https://eur-lex.europa.eu/eli/reg/2024/1689/oj
- Regulation (EU) 2026/1744: https://eur-lex.europa.eu/eli/reg/2026/1744/oj
- ESMA supervisory briefing on algorithmic trading: https://www.esma.europa.eu/sites/default/files/2026-02/ESMA74-1505669079-10311_Supervisory_Briefing_on_Algorithmic_Trading_in_the_EU.pdf

---

## 6. Qualified Timestamps (eIDAS)

### 6.1 Legal Framework

| Element | Requirement | VCP Component |
|---------|-------------|---------------|
| **Article 41** | Legal effect | TSA anchor |
| **Article 42** | Qualified timestamp | eIDAS-qualified TSA |
| **Presumption** | Accuracy of date/time | Not established by the PoC's `is_eidas_qualified` flag |

### 6.2 Legal Presumption

eIDAS Article 41(2):
> "A qualified electronic time stamp shall enjoy the presumption of the accuracy of the date and the time it indicates and the integrity of the data to which the date and time are bound."

### 6.3 VCP Implementation

**Current limitation:** The implementation derives its qualification flags from a caller-supplied boolean and a URL allowlist. It does not validate token signatures, message-imprint binding, or qualified trust-service status. These fields are PoC metadata and do not establish a legal presumption.

```python
class TSAAnchor:
    is_eidas_qualified: bool  # Caller-supplied claim; not independently validated
    
# PoC output fields; not verified qualification or a legal conclusion
result = {
    "is_eidas_qualified": True,
    "legal_presumption": True  # PoC-derived flag only
}
```

### 6.4 Primary Source URLs

- eIDAS: https://eur-lex.europa.eu/eli/reg/2014/910/oj

---

## 7. Verification Component Mapping

### 7.1 Regulatory Alignment Matrix

| VCP Component | SEC 17a-4 | MiFID II | DORA | EU clock sync (2025/1155) | AI Act | eIDAS |
|--------------|-----------|----------|------|--------|--------|-------|
| **SignatureVerifier** | ✓ | ✓ | ✓ | - | ✓ | ✓ |
| **MerkleVerifier** | ✓ | ✓ | ✓ | - | ✓ | - |
| **AnchorVerifier** | ✓ | - | ✓ | - | ✓ | ✓ |
| **TimingVerifier** | - | ✓ | - | ✓ | - | - |
| **DORAReporter** | - | - | ✓ | - | - | - |

A mark shows intended relevance, not that the component satisfies the rule. The
clock-synchronisation column was headed "RTS 25" until 25 December 2026.

### 7.2 Verification Flow

```
Input: VCPEvent + MerkleProof + AnchorRecord
         │
         ▼
┌─────────────────────────────────────────┐
│        VerificationEngine               │
├─────────────────────────────────────────┤
│  1. SignatureVerifier.verify()          │ → SEC 17a-4, eIDAS
│  2. MerkleVerifier.verify()             │ → SEC 17a-4, MiFID II
│  3. AnchorVerifier.verify()             │ → eIDAS Art.42, DORA
│  4. TimingVerifier.verify()             │ → EU 2025/1155, CAT
└─────────────────────────────────────────┘
         │
         ▼
Output: VerificationResult
        ├── status: PASSED/FAILED/WARNING
        ├── compliance_score: 0.0-1.0
        └── details: {per-component results}
```

---

## 8. Ambiguous Areas and Interpretations

### 8.1 Areas Requiring Clarification

| Area | Ambiguity | Jurisdictions | Recommendation |
|------|-----------|---------------|----------------|
| HFT Definition | Criteria vary | EU, JP, US | Document entity classification |
| Timestamp Application Point | "Accurate point" unspecified | EU | Follow ESMA Q&A guidance |
| Audit Trail "Sufficient Info" | Fields unspecified | US | Preserve all original content |
| AI Act Trading Algo Scope | Annex III unclear | EU | Monitor EC FAQ updates. See the ESMA briefing cited in §5.2 |
| DORA Third-Party ICT | Supervision node status | EU | Clarify with NCA |
| Japan Program Details | Source code vs parameters | JP | Consult FSA guidance |

### 8.2 Pending Regulatory Developments

| Development | Expected | Impact |
|-------------|----------|--------|
| DORA RTS/ITS Final | Published | Timeframe confirmation |
| UK PS21/3 Full Application | 2025-03-31 | 72h deadline active |
| AI Act high-risk requirements — Article 6(2) / Annex III | 2027-12-02 | Chapter III, Sections 1–3, except Article 6(5); applicability requires classification |
| AI Act high-risk requirements — Article 6(1) / Annex I | 2028-08-02 | Chapter III, Sections 1–3, except Article 6(5); applicability requires classification |
| ASIC CP386 Final | 2026-03 | AI-specific requirements |
| SEC proposal to rescind Rule 613 and add Rule 17a-26 (File No. S7-2026-40) | Comments due 2027-01-25 | CAT rows in §1.1 would need review if a final rule is adopted |

**AI Act timing correction — 10 November 2026:** the dates above follow
[Regulation (EU) 2026/1744, Article 1(40)(b)](https://eur-lex.europa.eu/eli/reg/2026/1744/oj),
which amends Article 113(c) of the AI Act. They do not postpone every provision
of the Act or establish that a trading system is high-risk. Other rows in this
historical mapping have not been revalidated by this correction.

**Note — 25 December 2026:** the DORA, UK PS21/3 and ASIC rows carry dates that have
passed. Their outcomes were not checked for this revision.

---

## 9. References

### 9.1 EU Regulations

1. MiFID II (2014/65/EU): https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:32014L0065
2. RTS 25 (2017/574), repealed with effect from 2 March 2026: https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:32017R0574. Replaced by Delegated Regulation (EU) 2025/1155: https://eur-lex.europa.eu/eli/reg_del/2025/1155/oj
3. RTS 6 (2017/589): https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:32017R0589
4. DORA (2022/2554): https://eur-lex.europa.eu/eli/reg/2022/2554/oj
5. AI Act (2024/1689): https://eur-lex.europa.eu/eli/reg/2024/1689/oj
6. MAR (596/2014): https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:32014R0596
7. eIDAS (910/2014): https://eur-lex.europa.eu/eli/reg/2014/910/oj
8. GDPR (2016/679): https://eur-lex.europa.eu/eli/reg/2016/679/oj

### 9.2 UK Regulations

9. UK MiFID II: https://www.legislation.gov.uk/uksi/2018/1149/contents/made
10. FCA SYSC 18: https://www.handbook.fca.org.uk/handbook/SYSC/18
11. FCA MAR 7A: https://www.handbook.fca.org.uk/handbook/MAR/7A
12. PS21/3: https://www.bankofengland.co.uk/prudential-regulation/publication/2021/march/operational-resilience-of-fmis-policy-statement

### 9.3 US Regulations

13. SEC Rule 17a-4: https://www.sec.gov/files/rules/final/2022/34-96034.pdf
14. CAT NMS Plan: https://www.catnmsplan.com/
15. Regulation SCI: https://www.sec.gov/rules/final/2014/34-73639.pdf
16. FINRA Rule 3110: https://www.finra.org/rules-guidance/rulebooks/finra-rules/3110
17. FINRA Rule 4590: https://www.finra.org/rules-guidance/rulebooks/finra-rules/4590
18. CFTC Rule 1.31: https://www.cftc.gov/sites/default/files/idc/groups/public/@lrfederalregister/documents/file/2017-05200a.pdf

### 9.4 Other Jurisdictions

19. Japan FIEA: https://www.fsa.go.jp/common/law/fie01.pdf
20. MAS TRM: https://www.mas.gov.sg/-/media/mas/regulations-and-financial-stability/regulations-guidance-and-licensing/cross-sector/technology-risk-management/guidelines-on-risk-management-practices---technology-risk.pdf
21. SFC Guidelines: https://www.sfc.hk/-/media/EN/files/ER/PDF/Guidelines-on-Electronic-Trading.pdf
22. ASIC MIR: https://download.asic.gov.au/media/1344732/mir-securities-20100501.pdf
23. CSA NI 23-103: https://www.osc.ca/sites/default/files/pdfs/irps/ni_20121213_23-103_electronic-trading-dea.pdf
24. FINMA 2013/8: https://www.finma.ch/en/~/media/finma/dokumente/dokumentencenter/myfinma/rundschreiben/finma-rs-2013-08.pdf

### 9.5 Technical Standards

25. RFC 8032 (EdDSA): https://datatracker.ietf.org/doc/html/rfc8032
26. RFC 6962 (CT): https://datatracker.ietf.org/doc/html/rfc6962
27. RFC 3161 (TSP): https://datatracker.ietf.org/doc/html/rfc3161
28. NIST SP 800-53: https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-53r5.pdf

---

## Document History

| Version | Date | Changes |
|---------|------|---------|
| 1.0 | 2026-01-26 | Initial regulatory mapping |
| 1.0, corrected | 2026-11-10 | AI Act application dates (§8.2) |
| 1.0, corrected | 2026-12-25 | EU clock-synchronisation source, AI Act log retention, DORA articles and time limits, MiFIR Article 25, SEC Rule 17a-4 wording, SEC proposal on Rule 613 |

---

**VeritasChain Standards Organization**  
info@veritaschain.org | https://veritaschain.org

*"Verify, Don't Trust"*
