# How AI tools were used

I used **Claude Code** (Anthropic's CLI coding assistant) throughout. This project's `CLAUDE.md`
holds the stack, module boundaries and conventions I gave it. A short handoff note and a local
decision log carried context between steps.

## How the work was split

For each design question, the assistant laid out the options with their trade-offs and a
recommendation, and I made the choice. The decisions are in [decisions.md](decisions.md). It wrote
the code, tests, Docker setup and docs, and ran everything it built: the stack, the tests, real Trivy
scans, and a comparison of API output with direct SQL.

## Skills I used

Besides plain prompting, I used three skills for Claude Code (the first two are from Matt Pocock's
skills collection):

- **`grilling` ("grill me")**: to be questioned on the plan and the design decisions before building,
  so the options and trade-offs were argued out first.
- **`handoff`**: to write a handoff note at the end of a working session, so the next session could
  resume from the repo state, the decisions made, the open questions and the next step instead of
  from memory.
- **`code-review`**: near the end, a review of everything since the first commit along two separate
  axes, run by two parallel reviewers. *Standards* checks the code against `CLAUDE.md` plus a list of
  code smells, and *Spec* checks it against the assignment and my recorded decisions. It found no
  breach of the documented rules and a handful of smell-level suggestions. It also found one real gap,
  which I confirmed by reading the code: a shutdown during the "vulnerability database unavailable"
  path could still record failures. Its line numbers counted lines in the combined diff, not in the
  files, so each finding had to be checked in the code before I trusted it.

## Where it helped

- **Checking assumptions against real data.** Before the schema was settled, I ran Trivy on
  `alpine:3.12` and we compared the schema and parser against that real report instead of memory. The
  later real runs found things no reading would have: 49 CVEs with different severities across
  images, and non-`CVE` IDs such as `GHSA-` and `DLA-`.
- **Tracing a 1.5 GB download.** The first `nginx:1.19` scan took 267 seconds. A debug run showed that
  one jar file made Trivy download its Java database. Skipping that file cut the scan to about 20
  seconds with identical findings, tested on all 10 images.
- **Tests that can fail.** The API tests encode the tricky rules (a CVE counted once at its highest
  severity, filters, 404 cases). To check the tests were meaningful, two rules were deliberately
  broken and the right tests failed.
- **Option write-ups.** Having each trade-off written down made it easier to decide, and the log
  makes the reasoning easy to revisit.

## Where it hurt, or needed correcting

- **Schema recommendations I changed.** It first recommended a separate `packages` table and "highest
  severity wins" for a CVE's severity. I chose package columns on the finding and severity per
  finding. It later pointed out that "highest wins" can never lower a rating, which supported that
  choice.
- **A recommendation I questioned.** It proposed downloading the 1.5 GB Java database up front. I
  asked what actually triggered the download before accepting, and the investigation found a better
  fix.
- **Facts from memory.** Several Trivy details it stated early (flags, how the caches behave) were from
  memory. I had it check them against the real tool. One claim in the decision log was wrong (that an
  empty tag returns 400, when it matches no route and returns 404) and was corrected after testing.
  Where something was never tested, such as parallel scans sharing Trivy's cache and Docker Hub rate
  limits, the docs say so.
- **Process slips.** A first attempt to create all the files in one shell command failed to parse and
  created nothing. A mistyped test command hid its output until it was rerun. It wrote `function`
  declarations until I asked for arrow functions.

## Walls I hit and moved on from

- My machine has Node 20 and Vitest 5 needs Node 22. Tests ran in a container first, and now run
  through a Compose service.
- In one scan cycle the first result arrived about 77 seconds after the cycle was due, and I could not
  explain it. I added a "cycle started" log line and did not chase it further.
- Docker Hub rate limits were never reached, so behaviour at the limit is untested.
- The results come from one day's data and end-of-life images. Trivy's advisories for old releases are
  limited, so the numbers say little about how exposed those images really are.

## What was verified, and how

Each design decision was made from the assistant's options and recorded in [decisions.md](decisions.md).
The assistant ran these checks rather than assuming: the parser and schema against a real report, the
API against direct SQL for every image, the final scan flags in a real cycle, deliberate breakage of
the API tests, and the README steps on a clean copy of the project. Add here what you checked yourself.
