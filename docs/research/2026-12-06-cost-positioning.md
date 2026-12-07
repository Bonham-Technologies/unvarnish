# How AI code-review tools charge, and how Unvarnish's costs compare

Date: 2026-12-06. Ticket: UNVAR-126.

Status: research note for customer discovery. This note changes nothing about Unvarnish's
price, licence, site or public claims, and is not a pricing proposal.

## The question

Hypothesis: buyers in restricted environments (regulated, classified or otherwise network-isolated
sites) may care more about running inference on infrastructure they control, with a cost they can
predict before the work starts, than about the per-seat or per-credit pricing that hosted AI
code-review services use.

This note collects the published facts needed to test that hypothesis, lists what is unknown, and
ends with a recommendation on whether to use it in positioning.

## These are different products

CodeRabbit, Greptile and Qodo are pull-request review services: they comment on every pull request
a team opens, all year. Unvarnish is a command-line tool a consultant runs once per engagement to
vet and compare internally built tools (secrets, dependencies, end-of-life runtimes, deployment
exposure, architecture and requirements documents, a consolidation comparison). One is an ongoing
team subscription; the other is a per-engagement cost.

So this note does not say one is cheaper than the other. Seats, credits and tokens are different
units, priced against different work. What can be compared fairly is the *shape* of the cost:
what the billing unit is, how much of it is known in advance, who controls the inference, and
which tier unlocks self-hosting or air-gapped operation.

## Method

- Vendor facts come only from each vendor's own pricing page and documentation, read on
  2026-12-06 at the URLs given. Prices are in US dollars as published that day; vendors change them.
- Unvarnish facts come from this repository; each one names the file it comes from.
- Where a vendor does not publish a number ("contact sales", "custom"), this note says so and
  does not estimate it. Arithmetic in the illustration section is labelled as an assumption.

## Vendor summaries (as published, 2026-12-06)

### CodeRabbit

Sources: <https://www.coderabbit.ai/pricing>,
<https://docs.coderabbit.ai/self-hosted/overview> (both accessed 2026-12-06).

- **Billing unit:** per user per month, charged only for developers who create pull requests.
  Essentials $30 monthly or $24 billed annually; Team $60 or $48; Advanced $90 or $72;
  Enterprise "Contact Us".
- **Included usage:** per-developer hourly review limits (5, 8, 10 and 12 reviews an hour from
  Essentials to Enterprise), "subject to our Fair Usage Policy"; 1, 5, 10 and 20 linked
  repositories by tier. Reviews of public repositories are free.
- **Beyond the allowance:** "Continued reviews cost $0.25 per reviewed file and are added to the
  monthly invoice"; admins choose Automatic, On demand or Off and set a monthly spending cap.
  An agent product is billed in credits at $1 a credit; full-codebase "Deep Scan" pricing
  "depends on the scan" and is not published.
- **Deployment:** self-hosting is listed only on Enterprise. The self-hosted docs say it is
  "available for CodeRabbit Enterprise customers with 500 or more user seats". The agent runs in
  the customer's infrastructure and connects to "your own large language model provider or
  account"; "code and prompt data leave it only to reach the LLM provider". Fully offline
  operation, and which model servers are supported, are not documented publicly ("detailed
  configuration ... provided to Enterprise customers").

### Greptile

Sources: <https://www.greptile.com/pricing>,
<https://www.greptile.com/docs/self-hosting/deployment-options>,
<https://www.greptile.com/docs/self-hosting/self-hosted-greptile> (all accessed 2026-12-06).

- **Billing unit:** prepaid credits at $1 each, shared across the organisation, with "no seat
  fees". A Base review costs 1 credit, Plus 3, Apex 10. Starter is free for one active developer
  with 50 credits a month. Enterprise is custom-priced.
- **Included usage:** whatever credits are bought; overage terms are not stated on the page.
- **Deployment:** self-hosting ("Self-host in your own infrastructure") is an Enterprise item;
  "Self-hosted requires a license", price not published. The docs offer Docker Compose (up to
  100 developers) and Kubernetes (100+), and publish server sizes, from 4 cores, 16 GB RAM and
  100 GB storage for 5 to 10 developers. One docs page says "The entirety of Greptile's service
  can be self-hosted in an air-gapped environment" and lists "Any OpenAI-compatible API"; the
  newer deployment page names OpenAI, Anthropic, AWS Bedrock, Azure OpenAI and GCP Vertex AI,
  and requires three model types (a reasoning model, a fast model and an embeddings model).
  Running with a locally hosted model inside the air gap is not described step by step.

### Qodo

Sources: <https://www.qodo.ai/pricing/>, <https://docs.qodo.ai/pricing-and-usage>,
<https://docs.qodo.ai/on-prem>, <https://docs.qodo.ai/on-prem/ai-gateway> (all accessed
2026-12-06).

- **Billing unit:** pooled credits, "no per-seat pricing". Pro Team: "$30 /mo", "~19 PR reviews
  2,000 credits", "$.015 per credit, pooled across the team". The page also shows "$30 $60 $240"
  without labelling the larger amounts; this note does not guess what they buy. Enterprise:
  custom pricing.
- **Included usage:** credits renew monthly and "expire at the end of each monthly cycle".
  Review cost varies with the size and risk of the change; the FAQ gives "About $1.55 on
  average". "Overage at the same rate, up to a cap you set." A 14-day free trial.
- **Deployment:** "on-prem/air-gapped deployment" and BYOK (bring your own LLM keys) are listed
  on Enterprise only. The on-prem docs describe a Kubernetes install; its AI gateway routes
  review models to OpenAI, Azure OpenAI, Anthropic, Amazon Bedrock, Vertex AI or the Gemini API,
  or to "your approved OpenAI-compatible endpoint", which must implement the Responses API
  ("A service that implements only Chat Completions does not satisfy this configuration").
  The docs do not describe running fully offline.

## Comparison table

| | CodeRabbit | Greptile | Qodo | Unvarnish |
|---|---|---|---|---|
| What it is | PR review service | PR review service | PR review service | One-off audit CLI run by a consultant |
| Billing unit | user / month | credits ($1 each), 1 to 10 per review | credit ($0.015), pooled | none for the software; model tokens or own hardware |
| Price published | yes, below Enterprise | yes, below Enterprise | Pro Team only | software is free (Apache-2.0) |
| Usage included | hourly reviews per developer | credits bought | ~2,000 credits / $30, expire monthly | n/a |
| Overage | $0.25 per reviewed file, capped by admin | not stated | same rate, capped by admin | run stops at `budget.max_tokens` |
| Self-hosted | Enterprise, 500+ seats | Enterprise, licence | Enterprise | always; it is a local CLI |
| Air-gapped | not documented | stated in docs, Enterprise | listed on Enterprise | documented (`docs/site-kit.md`) |
| Own model | own provider or account | listed providers, OpenAI-compatible on one page | gateway, Responses API required | any OpenAI-compatible server, or Anthropic |
| Self-hosted price | not published | not published | not published | n/a |

All vendor cells: vendor pages listed above, accessed 2026-12-06.

## Unvarnish's cost model and controls

Unvarnish is licensed under Apache-2.0 (`LICENSE`, `README.md`), so there is no licence fee,
no seat count and no tier gate on self-hosting or air-gapped use. The cost of a run is the model
inference it uses, plus the consultant's time.

Controls, each checked in the repository on 2026-12-06:

- **Estimate before spending:** `unvarnish run --dry-run` prints a token estimate per model phase
  and changes nothing (`src/unvarnish/cli.py`, `run`; `README.md`, "Model phases and cost").
  The module-rollup estimate is an upper bound after a small edit (`docs/operations.md`,
  "Cost and time").
- **Hard cap:** `budget.max_tokens` caps the whole run across phases and tools; prompt-cache reads
  count at a tenth (`CACHE_READ_WEIGHT = 10` in `src/unvarnish/model/budget.py`). A capped run
  exits with code 3 and resumes on the next `run` (`src/unvarnish/cli.py`; `README.md`).
- **Spend report:** `unvarnish cost` lists tokens per tool and phase, with an upper-bound cost
  when `budget.prices` are set (`src/unvarnish/cli.py`, `cost`).
- **Pay once per change:** every model response is cached, so a rerun pays only for units whose
  inputs changed (`README.md`, "Model configuration").
- **Batch mode:** `batch: true` on an Anthropic backend sends verify and prose calls through the
  Message Batches API "at half the synchronous price"; extract and rollups stay synchronous, and
  batches are not eligible for zero data retention (`docs/operations.md`, "Batch mode").
- **Vet the model first:** `unvarnish model selftest` scores a model on a bundled fixture in three
  or four calls (roughly 8,000 prompt tokens), works air-gapped, and honours the budget cap
  (`docs/operations.md`, "Model self-test"; `src/unvarnish/cli.py`).
- **Own model server:** any OpenAI-compatible chat-completions server (vLLM, Ollama, LM Studio, a
  gateway) online or air-gapped; the site kit carries the Docker image and offline data to a
  network with no internet access (`README.md`; `docs/site-kit.md`).

Measured runs recorded in `docs/operations.md` ("Cost and time"), as examples rather than quotes:

| Run | Size | Result |
|---|---|---|
| Anthropic, Sonnet 5.5 extract, Opus 5.5 rest, low effort | 1,402 units | about 40 minutes, $35 to $48 |
| Same codebase split as four tools plus comparison | 1,124 units | about 25 minutes, $22 |
| Open-weights coder model via a hosted OpenAI-compatible API, 32k window | 148 units | about 14 minutes, 920,000 tokens, about $0.08 |
| Air-gapped, 14B open-weights model on an 8-core CPU | 45 units | extract 3.5 hours, rollup 31 minutes |

### Realistic cost drivers

For each option, the published price is not the whole cost.

- **CodeRabbit:** seat count (developers who open PRs) times tier; per-file charges beyond the
  hourly allowance; Enterprise and self-hosting at unpublished prices with a 500-seat floor; in
  self-hosted mode, the customer's own LLM provider bill on top.
- **Greptile:** number and depth of reviews (Base, Plus, Apex differ tenfold); for self-hosting,
  an unpublished licence, servers of the published sizes, PostgreSQL with pgvector (listed for
  the Kubernetes install), and the customer's own three model types.
- **Qodo:** review volume and size (credits per review vary); unused credits expire monthly; for
  on-prem, unpublished Enterprise pricing, a Kubernetes cluster and a model endpoint that
  implements the Responses API.
- **Unvarnish:** the number of units analysed (roughly, the size of the code), the models chosen
  per phase and their effort, and the provider's token prices; or, air-gapped, the customer's
  own model server: hardware (GPU or CPU), power, and wall-clock time (hours on CPU), plus the
  risk that a small model scores "weak" or "unfit" on the self-test. The consultant's time is a
  further cost, not measured here and outside this note.

### An illustration, with stated assumptions

Assumption, not data: a team of 10 developers who all open pull requests, 80 pull requests a month.

- CodeRabbit Team, billed annually: 10 x $48 = $480 a month, if reviews stay within the hourly
  allowance.
- Greptile Pro: 80 x 1 credit = $80 a month at Base depth; 80 x 10 = $800 at Apex depth.
- Qodo Pro Team: about 80 x $1.55 = $124 a month at the FAQ's average; actual cost varies with
  pull request size.
- Unvarnish has no equivalent figure: it does not review pull requests. Its nearest unit is one
  audit of a codebase, measured above at $22 to $48 on a hosted frontier model for about 1,100 to
  1,400 units, or the customer's own hardware time when air-gapped. CodeRabbit's full-codebase
  Deep Scan is the nearest vendor analogue, and its price is not published.

These numbers show the cost shapes (recurring per seat, recurring per review, one-off per audit);
they are not a ranking.

## How Unvarnish's licence and deployment model fit the hypothesis

- **Fits:** the three vendors publish self-hosted or air-gapped operation only on an
  Enterprise tier with unpublished pricing (CodeRabbit adds a 500-seat minimum). Unvarnish has no
  tier: the same Apache-2.0 tool runs on a laptop, in Docker, or from the air-gapped site kit,
  against the customer's own model server. The pre-run estimate and the hard token cap give a
  ceiling before any money is spent, which per-review credits and per-file overage give only as
  an admin-set monthly cap.
- **Does not fit, or not yet known:** a restricted buyer still pays for inference, either as
  tokens or as hardware and slow CPU runs; the cap is in tokens, not currency; the estimate is an
  estimate. Open-weights models on modest hardware may score weak on the self-test, which moves
  cost into hardware or time. And Unvarnish is sold, if at all, as part of a consultant's
  engagement, so the buyer's predictability question may be about the consultant's fee rather
  than the tool's tokens.
- **Licence:** Apache-2.0 lets a client inspect, keep and rerun the tool after the engagement,
  which may matter to buyers who must approve software before it enters an isolated network. This
  is untested with buyers.

## Customer feedback

None yet. No buyer or prospect has been asked about this hypothesis; every statement about buyer
preference in this note is a hypothesis to test.

## Discovery questions

Spend predictability
1. How do you approve spend on AI tooling today: a fixed annual amount, per-project budgets, or
   metered usage with a cap?
2. Would a fixed per-engagement estimate with a hard ceiling change how quickly you could approve
   a code audit, compared with a seat or credit subscription?
3. Who pays for model inference on your network today, and is GPU capacity already budgeted?

Privacy and data handling
4. May source code leave your network for model inference at all? Under what agreement (zero
   retention, regional hosting, none)?
5. If a hosted review tool offers self-hosting but still calls an external model provider, does
   that meet your policy?

Deployment control
6. Do you already run a model server (vLLM, Ollama, a gateway)? Which API does it expose:
   OpenAI chat completions, the Responses API, or something else?
7. What does it take to bring new software into an isolated network: a security review, a
   licence review, a vendor contract? Does an open-source licence shorten that?
8. Is a one-off audit of existing internal tools a need you have, separately from ongoing pull
   request review, or do you expect one product to do both?

## Caveats

- Vendor pages were read once, on 2026-12-06, partly through an automated page reader; prices,
  tiers and docs change. Re-check each URL before quoting any figure externally.
- Enterprise prices, self-hosted licence prices and CodeRabbit's Fair Usage Policy terms are not
  published and are not estimated here.
- Vendor docs for self-hosting differ between pages (Greptile's provider list) or leave offline
  operation undocumented (CodeRabbit, Qodo). Absence from a public page does not mean a vendor
  cannot do it.
- Unvarnish's measured costs come from a few runs on particular codebases and models; they are
  not a forecast for any client.
- The products do different jobs; no row of the comparison table implies that one replaces the
  other.

## Recommendation

**Go, as a discovery hypothesis; no-go on price comparison.** Lead discovery conversations with
restricted-environment buyers on deployment control (no tier gate, the customer's own model
server, air-gapped site kit) and on cost known before the run (dry-run estimate, hard token cap,
spend report). Do not position Unvarnish as a cheaper alternative to PR review services, and make
no public price or cost-comparison claim, until the discovery questions above have answers from
at least a handful of buyers. Revisit this note when that feedback exists.
