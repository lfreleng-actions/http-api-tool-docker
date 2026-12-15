# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

# hatch-vcs writes _version.py at build time and it is not committed
# (.gitignore), so a clean checkout has no module for a type checker
# to read. This stub gives __version__ the type the generated file
# declares.

__version__: str
