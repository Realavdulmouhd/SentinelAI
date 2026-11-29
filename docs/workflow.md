# Engineering workflow

## Systems of record

| Information | System | Reason |
| --- | --- | --- |
| Source code, build files, tests | GitHub repository | Authoritative history |
| Builds, tests, static and security checks | GitHub Actions | Runs on every pull request |
| Epics, stories, tasks, bugs, research spikes, sprints | Jira (project key `SAI`) | Backlog refinement, sprint planning and reporting |
| Technical decisions, specifications, research methods | Repository `docs/` | Versioned with the code they describe; reviewable in pull requests |
| Literature notes, sprint reviews, retrospectives | Confluence | Working notes that do not belong to a code revision |
| Public bug reports and security reports | GitHub Issues and private vulnerability reporting | Reachable by people without Jira access; triaged into Jira |

The Jira project is not yet created; until it is, the seed backlog is `docs/backlog.md`.

Each fact lives in one place. Jira issues link to commits and pull requests through issue keys;
they do not copy design text from `docs/`. Confluence pages link to repository documents rather
than duplicating them.

## Issue types

- **Epic:** a deliverable spanning several sprints, one per roadmap phase or research direction.
- **Story:** a capability with user-visible or researcher-visible value.
- **Task:** engineering work without direct user value (CI, refactoring, tooling).
- **Bug:** a defect, with reproduction steps, expected and observed behaviour, environment, and a
  linked regression test once fixed.
- **Spike:** a time-boxed investigation that ends with a written finding, not code.

Each story, task and spike states its acceptance criteria before work starts.

## Labels

`networking`, `cpp`, `python`, `research`, `machine-learning`, `data-engineering`, `security`,
`testing`, `performance`, `documentation`, `infrastructure`. Defects use the Bug issue type
rather than a label.

## Branches and commits

- `main` is protected and always passes CI.
- Work happens on short-lived branches named `<type>/<KEY>-<topic>`, for example
  `feat/SAI-12-ipv4-decoder` or `fix/SAI-31-truncated-tcp-header`. The issue key links the
  branch to Jira.
- Commit subjects follow Conventional Commits (`feat`, `fix`, `test`, `perf`, `build`, `ci`,
  `docs`, `refactor`, `research`) in the imperative, under 72 characters. The body explains why,
  when the reason is not obvious, and ends with the issue key.
- One logical change per commit. History on shared branches is not rewritten.

## Pull requests

A pull request description contains:

1. The change and the reason for it.
2. Test evidence: commands run, results, CI link.
3. Known limitations and follow-up issues.
4. The Jira key.

Pull requests are self-reviewed against the template checklist after CI passes. A self-review is
recorded as such in the pull request and is not presented as independent review.

## Definition of Done

A Jira issue is Done when:

- the acceptance criteria are met and demonstrated;
- unit tests cover the new behaviour, including the expected failure cases;
- CI passes on the merged commit, with no new compiler or linter warnings;
- code handling untrusted input has been fuzzed or has a recorded reason why not;
- documentation affected by the change is updated in the same pull request;
- the pull request has been reviewed and merged, and the issue links to it.

Code written but not merged is In Review, not Done.

## Releases

Semantic versioning from `v0.1.0`. Each release has an annotated tag, a `CHANGELOG.md` entry, and
release notes listing verified capabilities, known limitations and the commit used for reported
results.
