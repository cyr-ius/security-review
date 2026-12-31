# The AGENTS.md file

`AGENTS.md`, at the root of the repository, holds the instructions your agent reads at the start of
every session. **It is not required**: at connection, the MCP server already explains to the agent when
and how to run a security review.

It reinforces this instruction: some agents only read part of the instructions received at
connection.

## Example

Copy these lines to the `AGENTS.md` file of the repository:

```markdown
# Instructions for AI agents

## Security
- Follow the instructions of the `security-review` MCP server, without waiting to be asked.
- Project name for this server: `<project-name>`.
- If it does not answer, say so. Never claim the review was done.
```

The project name is only useful when it differs from the name of the repository.

## What not to put in it

- **The steps of the review**: the server gives them up to date. A copy would age in each repository.
- **Your development standards**: the MCP server can provide them, for all the repositories
  ([development standards](../review/standards.md)).
- **The severity to fix**: it is set on the **Security policies** page
  ([findings to fix](../reference/prompts-tools.md#findings-to-fix)).

To see what the agent already receives, open
[**Agent guidance**](../review/standards.md#agent-guidance) on the **Standards** page.

!!! warning "An instruction is not a guarantee"
    An agent can ignore its instructions. To make the review mandatory, require it in the
    [gate](../review/gate.md#requiring-an-agent-review) of the pipeline.

## If your agent reads another file

Claude Code reads `CLAUDE.md`, and GitHub Copilot `.github/copilot-instructions.md`. Make them point to
`AGENTS.md` to keep a single source. For example, `CLAUDE.md`:

```markdown
The project instructions are in `AGENTS.md`. Follow them in full.

@AGENTS.md
```

## Next step

In shared mode, install the [VS Code extension or the IntelliJ plugin](ide.md) to see the findings
directly in your editor.
