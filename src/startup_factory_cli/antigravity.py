"""Recognize the native Gemini command form in role and task templates."""

import os
import re
import shlex


def swarm_command(template: str) -> tuple[str, str] | None:
    if "agy" not in template:
        return None
    try:
        argv = shlex.split(template)
    except ValueError:
        return None
    if not argv or os.path.basename(argv[0]) != "agy" or "{prompt_file}" not in argv:
        return None
    if (
        len(argv) != 4
        or argv[1] != "--model"
        or not re.fullmatch(r"gemini-[a-z0-9][a-z0-9.-]*", argv[2])
        or argv[3] != "{prompt_file}"
    ):
        raise ValueError("use agy --model <Gemini model ID from agy models> {prompt_file}")
    return argv[0], argv[2]
