# ARG contributor notes

Read [CONTEXT.md](CONTEXT.md) for the scanner flow and [TASK.md](TASK.md) for open work.
Local project notes live in MEMORY.md when present.

## Findings

- Lead with the affected resource, measured facts, one next action and a way to verify the result.
- Keep values, units and measurement windows together. Retain zero and false. Leave missing values unknown.
- Share formatting in `scripts/subscription_analysis/reasoning.py`. The API and reports use the same evidence rules.
- Label examples drawn from one resource. Preserve full instructions, exceptions, risks and raw evidence.
- Keep report links on the same page and share steps only within the same finding type when the text matches.

Run `python -m pytest tests/unit/test_finding_detail.py` from the repository root.
Run `npm run build` from `frontend` after changing the drawer or issue table.
