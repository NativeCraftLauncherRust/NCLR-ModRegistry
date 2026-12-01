import os
import re
import subprocess

from .common import MAX_DATA_FILE, MAX_RECORDS, MAX_REGISTRY_BYTES, REPO, require
from .registry import data_file_path

COMMIT = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
MAX_GIT_LIST = 3 << 20


def git_output(arguments, limit):
    with subprocess.Popen(["git", *arguments], cwd=REPO, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, env=os.environ | {"GIT_NO_REPLACE_OBJECTS": "1"}) as process:
        result = process.stdout.read(limit + 1)
        if len(result) > limit:
            process.kill()
            require(False, "Git object exceeds the Registry validation budget")
        require(process.wait() == 0, f"Git {arguments[0]} failed")
    return result


def names_in_diff(base, candidate):
    require(COMMIT.fullmatch(base) and COMMIT.fullmatch(candidate), "expected fixed Git commit IDs")
    diff = git_output(["diff", "--name-only", "-z", "--no-renames", "--no-ext-diff", base, candidate, "--"], MAX_GIT_LIST)
    return [part for part in diff.split(b"\0") if part]


def git_files(commit):
    require(COMMIT.fullmatch(commit), "expected a fixed Git commit ID")
    tree = git_output(["ls-tree", "-lrz", "--full-tree", commit, "--", "registry"], MAX_GIT_LIST)
    records = [row for row in tree.split(b"\0") if row]
    require(len(records) <= MAX_RECORDS, "too many Registry Git records")
    total = 0
    for record in records:
        metadata, _, name = record.partition(b"\t")
        mode, kind, object_id, size = metadata.split()
        require(name.isascii() and name.startswith(b"registry/"), "invalid Registry Git path")
        path = name.decode("ascii").removeprefix("registry/")
        require(data_file_path(path), f"unsafe Registry Git path {path!r}")
        require(mode == b"100644" and kind == b"blob", f"{path}: Registry inputs must be regular, non-executable blobs")
        size = int(size)
        total += size
        require(size <= MAX_DATA_FILE and total <= MAX_REGISTRY_BYTES, "Registry Git objects exceed byte budget")
        content = git_output(["cat-file", "blob", object_id.decode("ascii")], size)
        require(len(content) == size, "Git object length differs from tree entry")
        yield path, content
