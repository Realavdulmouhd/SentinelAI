# Engineering workflow

## Systems of record

| Information | System | Reason |
| --- | --- | --- |
| Source code, build files, tests | GitHub repository | Authoritative history |
| Builds, tests, static and security checks | GitHub Actions | Runs on every pull request |
| Bugs, research and engineering tasks, milestones | GitHub Issues, Milestones and a GitHub Project | Linked to branches, commits and pull requests in one place |
| Technical decisions, specifications, research methods | Repository `docs/` | Versioned with the code they describe; reviewable in pull requests |
| Literature notes, reviews, retrospectives | `docs/journal.md` and `docs/research/` | Kept with the code |
| Security reports | Private vulnerability reporting | Private until fixed; see `SECURITY.md` |

`docs/backlog.md` is the seed list; open items live as GitHub issues.

Each fact lives in one place. Issues link to commits and pull requests through issue numbers;
they do not copy design text from `docs/`.

## Issue forms

- Bug: what happened, the input, the commit and the expected result.
- Research task: question, method, data, acceptance criteria and milestone.

Engineering tasks use the research task form. Milestones take the place of epics. Every issue
states its acceptance criteria before work starts.

## Labels

`bug`, `research`, `c++`, `python`, `console`, `site`, `docs`, `ci`.

## Branches and commits

- `main` is protected and always passes CI.
- Work happens on short-lived branches named `<type>/<issue>-<topic>`, for example
  `feat/21-flow-file-writer`. The issue number links the branch to its issue.
- Commit subjects follow Conventional Commits (`feat`, `fix`, `test`, `perf`, `build`, `ci`,
  `docs`, `refactor`, `research`) in the imperative, under 72 characters. The body explains why,
  when the reason is not obvious, and ends with `Refs #<issue>`.
- One logical change per commit. History on shared branches is not rewritten.

## Pull requests

A pull request description contains:

1. The change and the reason for it.
2. Test evidence: commands run, results, CI link.
3. Known limitations and follow-up issues.
4. `Closes #<issue>`.

Pull requests are self-reviewed against the template checklist after CI passes. A self-review is
recorded as such in the pull request and is not presented as independent review.

## Definition of Done

An issue is Done when:

- the acceptance criteria are met and demonstrated;
- unit tests cover the new behaviour, including the expected failure cases;
- CI passes on the merged commit, with no new compiler or linter warnings;
- code handling untrusted input has been fuzzed or has a recorded reason why not;
- documentation affected by the change is updated in the same pull request;
- the pull request has been reviewed and merged, and the issue links to it.

Code written but not merged is In Review, not Done.

## Dependencies

Dependabot alerts stay on; no bot opens pull requests. Once a month, or when an alert fires, run
`uv lock --upgrade` in the repository and `npm update` in `frontend/`, push the branch, let the
full CI gate run, and commit the result yourself. Action pins are updated the same way: a new full
commit SHA with the version in a trailing comment.

## Releases

Semantic versioning from `v0.1.0`. Each release has an annotated tag, a `CHANGELOG.md` entry, and
release notes listing verified capabilities, known limitations and the commit used for reported
results.
