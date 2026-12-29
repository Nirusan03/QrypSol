## Git Workflow Rule
Never push commits directly to `main`. For every feature, fix, or README update:
1. Create a new descriptive branch (e.g., `feat/...`, `fix/...`, `docs/...`).
2. Commit the changes cleanly.
3. Push the branch and open a Pull Request using `gh pr create --fill`.
4. Merge the PR with `gh pr merge --merge --delete-branch` once checks pass.
