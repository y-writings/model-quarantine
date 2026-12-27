"""Single place for user-facing names.

The Linear issue left the command name undecided (`modelcheck` was a placeholder).
Rename the CLI by changing CLI_NAME and the matching `[project.scripts]` key.
"""

# Working command name. Change this constant and pyproject.toml [project.scripts]
# together if a different name is chosen later.
CLI_NAME = "mq"

# Distribution / Nix / Home Manager identity. Independent of the CLI name.
PACKAGE_NAME = "model-quarantine"
IMPORT_NAME = "model_quarantine"

# Environment variable prefix derived from the working CLI name.
ENV_PREFIX = "MQ"
